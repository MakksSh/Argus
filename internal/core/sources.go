package core

import (
	"errors"
	"slices"
	"time"

	"github.com/MakksSh/Argus/internal/subscription"
)

var ErrLastRoute = errors.New("last desired connection required")
var ErrInUse = errors.New("source still in use")
var ErrSource = errors.New("invalid subscription")

func (r *Repository) Secrets() (Secrets, error) {
	var v Secrets
	e := r.read(secretsPath, &v)
	return v, e
}

func (s Secrets) UserAgent(id string) string {
	if value := s.UserAgents[id]; value != "" {
		return value
	}
	return subscription.DefaultUserAgent
}

// Reusing a saved URL is a refresh; a different URL defaults to Argus when
// the caller didn't explicitly set a User-Agent.
func (s Secrets) UserAgentForURL(id, url string) string {
	if url != "" && s.URLs[id] == url {
		return s.UserAgent(id)
	}
	return subscription.DefaultUserAgent
}

func (s *Secrets) setUserAgent(id, value string) {
	if value == subscription.DefaultUserAgent || value == "" {
		delete(s.UserAgents, id)
		return
	}
	if s.UserAgents == nil {
		s.UserAgents = map[string]string{}
	}
	s.UserAgents[id] = value
}

// SetSourceUserAgent changes only the settings for the next HTTPS fetch.
func (r *Repository) SetSourceUserAgent(id, value string) error {
	value, err := subscription.NormalizeUserAgent(value)
	if err != nil {
		return err
	}
	if !validName.MatchString(id) {
		return ErrSource
	}
	sec, err := r.Secrets()
	if err != nil {
		return err
	}
	if sec.URLs[id] == "" {
		return ErrConflict
	}
	s, err := r.State()
	if err != nil {
		return err
	}
	sec.setUserAgent(id, value)
	s.Generation++
	return r.write(map[string][]byte{}, map[string]any{secretsPath: sec, statePath: s})
}

func (r *Repository) SetPasswordHash(hash string) error {
	v, e := r.Secrets()
	if e != nil {
		return e
	}
	v.PasswordHash = hash
	return r.write(map[string][]byte{}, map[string]any{secretsPath: v})
}

func (r *Repository) RemoveRoute(name string, stopped bool) error {
	cfg, e := r.Settings()
	if e != nil {
		return e
	}
	i := slices.IndexFunc(cfg.Connections, func(c Connection) bool { return c.Name == name })
	if i < 0 {
		return ErrConflict
	}
	if len(cfg.Connections) == 1 && !stopped {
		state, e := r.State()
		if e != nil {
			return e
		}
		if state.Current != nil {
			return ErrLastRoute
		}
	}
	cfg.Connections = slices.Delete(cfg.Connections, i, i+1)
	cfg.Revision++
	return r.write(map[string][]byte{}, map[string]any{settingsPath: cfg})
}

// Upgrade the original single-source catalog in memory. Persist membership
// only on a successful mutation. Never duplicate protected outbound payloads.
func (c *Catalog) InitSources(last Summary) {
	if c.Sources != nil {
		return
	}
	c.Sources = map[string]Source{}
	if len(c.Nodes) == 0 {
		return
	}
	s := Source{Summary: last}
	for _, n := range c.Nodes {
		s.IDs = append(s.IDs, n.ID)
	}
	c.Sources[Default] = s
}

func (r *Repository) Import(input, url string) (subscription.ImportResult, error) {
	// Importing an offline snapshot through the legacy CLI does not unlink
	// the saved provider. A web PUT explicitly replaces the source type.
	sec, e := r.Secrets()
	if e != nil {
		return subscription.ImportResult{}, e
	}
	if url == "" {
		url = sec.URLs[Default]
	}
	return r.UpdateSource(Default, input, url, sec.UserAgentForURL(Default, url), false)
}

func (r *Repository) UpdateSource(id, input, url, userAgent string, remove bool) (subscription.ImportResult, error) {
	var result subscription.ImportResult
	if !validName.MatchString(id) {
		return result, ErrSource
	}
	if url != "" && !remove {
		var err error
		userAgent, err = subscription.NormalizeUserAgent(userAgent)
		if err != nil {
			return result, err
		}
	}
	s, e := r.State()
	if e != nil {
		return result, e
	}
	cfg, e := r.Settings()
	if e != nil {
		return result, e
	}
	cat, e := r.Catalog()
	if e != nil {
		return result, e
	}
	secret, e := r.Secrets()
	if e != nil {
		return result, e
	}
	cat.InitSources(s.LastImport)
	s.Generation++
	if remove {
		if _, ok := cat.Sources[id]; !ok {
			return result, ErrConflict
		}
		delete(cat.Sources, id)
	} else {
		result, e = subscription.ImportText(input)
		s.LastImport = Summary{result.Accepted, result.Rejected, result.Skipped, "ok"}
		if e != nil || len(result.Nodes) == 0 {
			s.LastImport.Result = "failed"
			if err := r.write(map[string][]byte{}, map[string]any{statePath: s}); err != nil {
				return result, err
			}
			return result, ErrSource
		}
		if result.Rejected > 0 {
			s.LastImport.Result = "partial"
		}
		src := Source{Updated: time.Now().UTC().Format(time.RFC3339), Summary: s.LastImport}
		for _, n := range result.Nodes {
			src.IDs = append(src.IDs, n.ID)
		}
		cat.Sources[id] = src
	}
	delete(secret.URLs, id)
	if url != "" && !remove {
		if secret.URLs == nil {
			secret.URLs = map[string]string{}
		}
		secret.URLs[id] = url
		secret.setUserAgent(id, userAgent)
	} else {
		delete(secret.UserAgents, id)
	}
	cfg.Subscriptions = cfg.Subscriptions[:0]
	available := map[string]bool{}
	for k, src := range cat.Sources {
		cfg.Subscriptions = append(cfg.Subscriptions, k)
		for _, key := range src.IDs {
			available[key] = true
		}
	}
	slices.Sort(cfg.Subscriptions)
	keep := map[string]bool{}
	for _, routes := range [][]Connection{cfg.Connections, s.Current.Routes(), s.Previous.Routes()} {
		for _, c := range routes {
			keep[c.Node] = true
		}
	}
	liveCount := len(cat.Nodes)
	old := append(cat.Nodes, cat.Missing...)
	cat.Nodes = []subscription.Node{}
	cat.Missing = nil
	for _, n := range result.Nodes {
		cat.Nodes = append(cat.Nodes, n)
		delete(available, n.ID)
		delete(keep, n.ID)
	}
	for i, n := range old {
		if available[n.ID] {
			cat.Nodes = append(cat.Nodes, n)
			delete(available, n.ID)
		} else if keep[n.ID] {
			if remove && i < liveCount {
				return result, ErrInUse
			}
			cat.Missing = append(cat.Missing, n)
		}
	}
	return result, r.write(map[string][]byte{}, map[string]any{catalogPath: cat, statePath: s, secretsPath: secret, settingsPath: cfg})
}
