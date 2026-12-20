package core

import (
	"errors"
	"slices"
	"strings"

	"github.com/MakksSh/Argus/internal/subscription"
)

// Import preserves the last usable catalog on failure. Only referenced absent
// nodes are retained, and never participate in a new selection.
func (r *Repository) Import(input, providerURL string) (subscription.ImportResult, error) {
	result, parseErr := subscription.ImportText(input)
	s, e := r.State()
	if e != nil {
		return result, e
	}
	s.Generation++
	s.LastImport = Summary{result.Accepted, result.Rejected, result.Skipped, "ok"}
	docs := map[string]any{statePath: s}
	if parseErr != nil {
		s.LastImport.Result = "failed"
		docs[statePath] = s
		return result, errors.Join(parseErr, r.write(map[string][]byte{}, docs))
	}
	cfg, e := r.Settings()
	if e != nil {
		return result, e
	}
	old, e := r.Catalog()
	if e != nil {
		return result, e
	}
	if result.Rejected != 0 {
		s.LastImport.Result = "partial"
	}
	docs[statePath] = s
	cat := Catalog{Subscription: Default, Nodes: result.Nodes}
	keep := map[string]bool{}
	for _, routes := range [][]Connection{cfg.Connections, s.Current.Routes(), s.Previous.Routes()} {
		for _, c := range routes {
			keep[c.Node] = true
		}
	}
	for _, n := range cat.Nodes {
		delete(keep, n.ID)
	}
	for _, n := range append(old.Nodes, old.Missing...) {
		if keep[n.ID] {
			cat.Missing = append(cat.Missing, n)
			delete(keep, n.ID)
		}
	}
	docs[catalogPath] = cat
	if providerURL != "" {
		var secrets Secrets
		if e = r.read(secretsPath, &secrets); e != nil {
			return result, e
		}
		if secrets.URLs == nil {
			secrets.URLs = map[string]string{}
		}
		secrets.URLs[Default] = providerURL
		docs[secretsPath] = secrets
	}
	return result, r.write(map[string][]byte{}, docs)
}

// Select mutates desired state only. The caller can repair one missing
// selection at a time; application later requires every node to be available.
func (r *Repository) Select(change Connection, expected *uint64) error {
	cfg, e := r.Settings()
	if e != nil {
		return e
	}
	if expected != nil && *expected != cfg.Revision {
		return ErrConflict
	}
	routes := slices.Clone(cfg.Connections)
	idx := slices.IndexFunc(routes, func(c Connection) bool { return c.Name == change.Name })
	if idx >= 0 {
		routes[idx] = change
	} else {
		routes = append(routes, change)
	}
	slices.SortFunc(routes, func(a, b Connection) int { return strings.Compare(a.Name, b.Name) })
	if !validRoutes(routes) {
		return errors.New("invalid connections or conflicting sockets")
	}
	cat, e := r.Catalog()
	if e != nil {
		return e
	}
	if _, e = Build([]Connection{change}, cat); e != nil {
		return e
	}
	if slices.Equal(cfg.Connections, routes) {
		return nil
	}
	cfg.Revision++
	cfg.Connections = routes
	return r.write(map[string][]byte{}, map[string]any{settingsPath: cfg})
}

func (r *Repository) Plan(expected *uint64) (*Revision, error) {
	cfg, e := r.Settings()
	if e != nil {
		return nil, e
	}
	if expected != nil && *expected != cfg.Revision {
		return nil, ErrConflict
	}
	cat, e := r.Catalog()
	if e != nil {
		return nil, e
	}
	return Build(cfg.Connections, cat)
}
