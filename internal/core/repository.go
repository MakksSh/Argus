package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/MakksSh/Argus/internal/storage"
	"github.com/MakksSh/Argus/internal/subscription"
)

const (
	settingsPath = "config/argus.json"
	secretsPath  = "config/secrets.json"
	catalogPath  = "data/catalog.json"
	statePath    = "data/state.json"
	activePath   = "runtime/active.json"
	previousPath = "runtime/previous.json"
	pendingPath  = "runtime/pending.json"
)

var ErrConflict = errors.New("stale revision; reload and retry")
var errInvalid = errors.New("invalid or unsupported Argus document; file preserved")

type Repository struct{ files *storage.Store }

// Document integrity guards accidental damage, not hostile local writers.
type document struct {
	Version int             `json:"version"`
	Kind    string          `json:"kind"`
	SHA     string          `json:"sha256"`
	Payload json.RawMessage `json:"payload"`
}

func strict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF || bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		return errInvalid
	}
	return nil
}

func encode(path string, v any) ([]byte, error) {
	p, e := json.Marshal(v)
	if e != nil {
		return nil, errInvalid
	}
	return json.Marshal(document{1, path, fmt.Sprintf("%x", sha256.Sum256(p)), p})
}

func (r *Repository) read(path string, v any) error {
	b, e := r.files.Read(path)
	if e != nil {
		return e
	}
	var doc document
	if strict(b, &doc) != nil || doc.Version != 1 || doc.Kind != path || doc.SHA != fmt.Sprintf("%x", sha256.Sum256(doc.Payload)) || strict(doc.Payload, v) != nil {
		return fmt.Errorf("%s: %w", path, errInvalid)
	}
	return nil
}

func (r *Repository) write(changes map[string][]byte, docs map[string]any) error {
	for path, v := range docs {
		b, e := encode(path, v)
		if e != nil {
			return e
		}
		changes[path] = b
	}
	return r.files.Commit(changes)
}

func snapshots(s State) map[string][]byte {
	m := map[string][]byte{activePath: nil, previousPath: nil}
	if s.Current != nil {
		m[activePath] = s.Current.Config
	}
	if s.Previous != nil {
		m[previousPath] = s.Previous.Config
	}
	if s.Pending == nil {
		m[pendingPath] = nil
	}
	return m
}

// Open is called inside the root lock. State is authoritative for confirmed
// snapshots. Restore damaged projections without consulting the catalog.
func Open(root string) (*Repository, error) {
	f, e := storage.Open(root)
	if e != nil {
		return nil, e
	}
	r := &Repository{f}
	s, e := r.State()
	if errors.Is(e, os.ErrNotExist) {
		return r, r.initialize(root)
	}
	if e != nil {
		return nil, e
	}
	if e = f.Commit(snapshots(s)); e != nil {
		return nil, e
	}
	return r, nil
}

func (r *Repository) State() (State, error) {
	var s State
	if e := r.read(statePath, &s); e != nil {
		return State{}, e
	}
	if !s.valid() {
		return State{}, errInvalid
	}
	return s, nil
}

func (r *Repository) SetWebListen(raw string) error {
	ap, e := WebAddress(raw)
	if e != nil {
		return e
	}
	cfg, e := r.Settings()
	if e != nil {
		return e
	}
	cfg.WebListen = ap.String()
	cfg.Revision++
	return r.write(map[string][]byte{}, map[string]any{settingsPath: cfg})
}

func (r *Repository) Settings() (Settings, error) {
	var v Settings
	if e := r.read(settingsPath, &v); e != nil {
		return Settings{}, e
	}
	if !validRoutes(v.Connections) {
		return Settings{}, errInvalid
	}
	return v, nil
}

func (r *Repository) Catalog() (Catalog, error) {
	var v Catalog
	e := r.read(catalogPath, &v)
	return v, e
}

// Save atomically journals the process lease, pending intent and confirmed
// snapshots. After an uncertain I/O failure do not guess which process to kill.
func (r *Repository) Save(s State, candidate []byte) (State, error) {
	current, e := r.State()
	if e != nil {
		return s, e
	}
	if s.Generation != current.Generation {
		return s, ErrConflict
	}
	if !s.valid() {
		return s, errInvalid
	}
	m := snapshots(s)
	if s.Pending != nil && candidate != nil {
		m[pendingPath] = candidate
	}
	s.Generation++
	return s, r.write(m, map[string]any{statePath: s})
}

func legacy(root, name string) ([]byte, error) {
	fd, e := syscall.Open(filepath.Join(root, name), syscall.O_NOFOLLOW|syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Size() > 32<<20 {
		return nil, errInvalid
	}
	return io.ReadAll(io.LimitReader(f, (32<<20)+1))
}

func (r *Repository) initialize(root string) error {
	for _, path := range []string{settingsPath, secretsPath, catalogPath, activePath, previousPath, pendingPath, "backup/catalog.json", "backup/runtime.json"} {
		if _, e := r.files.Read(path); !errors.Is(e, os.ErrNotExist) {
			return errors.New("incomplete workspace; refusing to initialize over existing documents")
		}
	}
	cat := Catalog{Subscription: Default, Nodes: []subscription.Node{}}
	var s State
	changes := map[string][]byte{}
	aliases := map[string]string{}
	b, e := legacy(root, "catalog.json")
	if e != nil {
		return e
	}
	if b != nil {
		var old struct {
			Nodes []subscription.Node `json:"nodes"`
		}
		if strict(b, &old) != nil || len(old.Nodes) == 0 {
			return errInvalid
		}
		seen := map[string]bool{}
		for _, n := range old.Nodes {
			if !validID(n.ID, 24) {
				return errInvalid
			}
			if _, e := subscription.GenerateConfig(n, Loopback, 2081, Loopback); e != nil {
				return errInvalid
			}
			id, e := subscription.CanonicalID(n)
			if e != nil {
				return errInvalid
			}
			aliases[n.ID] = id
			n.ID = id
			if !seen[id] {
				cat.Nodes = append(cat.Nodes, n)
				seen[id] = true
			}
		}
		changes["backup/catalog.json"] = b
		s.LastImport = Summary{Accepted: len(cat.Nodes), Skipped: len(old.Nodes) - len(cat.Nodes), Result: "migrated"}
	}
	b, e = legacy(root, "runtime.json")
	if e != nil {
		return e
	}
	if b != nil {
		var old struct {
			Current  *Revision `json:"current,omitempty"`
			Previous *Revision `json:"previous,omitempty"`
			Process  *Launch   `json:"process,omitempty"`
			Pending  *Pending  `json:"pending,omitempty"`
		}
		if strict(b, &old) != nil {
			return errInvalid
		}
		// The shipped CLI emitted exactly this representation (including omitted
		// nil fields). Refuse duplicate keys or ambiguous third-party documents.
		exact, err := json.Marshal(old)
		if err != nil || !bytes.Equal(exact, b) {
			return errInvalid
		}
		s.Current, s.Previous, s.Process, s.Pending = old.Current, old.Previous, old.Process, old.Pending
		for _, rev := range []*Revision{s.Current, s.Previous} {
			if rev != nil {
				if rev.Connections != nil || !ValidRevision(rev) {
					return errInvalid
				}
				if id, ok := aliases[rev.Node]; ok {
					rev.Node = id
				} else {
					var cfg subscription.Config
					if json.Unmarshal(rev.Config, &cfg) != nil {
						return errInvalid
					}
					var meta struct{ Protocol string }
					if json.Unmarshal(cfg.Outbounds[0], &meta) != nil {
						return errInvalid
					}
					if meta.Protocol == "vmess" {
						id, e := subscription.SnapshotVMessID(cfg.Outbounds[0])
						if e != nil {
							return errInvalid
						}
						rev.Node = id
					}
				}
			}
		}
		if !s.valid() {
			return errInvalid
		}
		changes["backup/runtime.json"] = b
	}
	for k, v := range snapshots(s) {
		changes[k] = v
	}
	cfg := Settings{WebListen: Loopback + ":8090", Subscriptions: []string{Default}, Connections: s.Current.Routes()}
	return r.write(changes, map[string]any{settingsPath: cfg, secretsPath: Secrets{URLs: map[string]string{}}, catalogPath: cat, statePath: s})
}
