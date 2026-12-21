package core

import (
	"errors"
	"slices"
	"strings"
)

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
