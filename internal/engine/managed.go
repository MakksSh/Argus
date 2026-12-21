package engine

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/MakksSh/Argus/internal/core"
	"github.com/MakksSh/Argus/internal/storage"
	"github.com/MakksSh/Argus/internal/supervisor"
)

const serviceMarker = ".supervised"

// Managed is intentionally independent of the catalog, state and manager lock.
func Managed(root string) (bool, error) {
	st, e := os.Lstat(filepath.Join(root, serviceMarker))
	if errors.Is(e, os.ErrNotExist) {
		return false, nil
	}
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return false, errors.New("invalid service marker")
	}
	return true, nil
}

// Enable is an offline, one-way handoff. Do not start a competing controller.
func Enable(root string) error {
	repo, e := core.Open(root)
	if e != nil {
		return e
	}
	s, e := repo.State()
	if e != nil {
		return e
	}
	if s.Pending != nil || s.Process != nil {
		return errors.New("stop the standalone runtime before service-init")
	}
	if enabled, e := Managed(root); e != nil || enabled {
		return e
	}
	if e = storage.WritePrivate(filepath.Join(root, serviceMarker), []byte("argus-xray-v1\n")); e != nil {
		return e
	}
	dir, e := os.Open(root)
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}

// A dropped session cannot keep a candidate running. If the owner died after
// staging, the supervisor has already restored active.json (or remained idle).
// Never run provider-dependent checks just to acknowledge a clean boot.
func (r *runtimeController) reconcile(action string) error {
	pid, digest, e := r.session.Do("status")
	if e != nil {
		return e
	}
	s := r.state
	if action == "stop" {
		return nil
	}
	if pid != 0 {
		if s.Current == nil {
			return errors.New("running child without confirmed state")
		}
		want := fmt.Sprintf("%x", sha256.Sum256(s.Current.Config))
		if digest != want {
			pid, digest, e = r.session.Do("sync")
			if e != nil {
				return e
			}
			if pid == 0 || digest != want {
				return errors.New("could not reconcile replayed active configuration")
			}
			for _, route := range s.Current.Routes() {
				if e = r.waitReady(pid, route.Port, route.Listen); e != nil {
					return e
				}
			}
		}
	}
	if s.Pending != nil && (pid != 0 || !s.Pending.Restore) {
		s.Pending = nil
		s.LastChange = "interrupted"
		return r.save(s)
	}
	return nil
}

func (r *runtimeController) launchManaged(binary string, rev *runtimeRevision) error {
	// A rollback uses a different pending file than the rejected candidate.
	if e := r.save(r.state); e != nil {
		return e
	}
	pid, digest, e := r.session.Do("launch")
	if e != nil {
		return e
	}
	if pid < 2 || digest != fmt.Sprintf("%x", sha256.Sum256(rev.Config)) {
		return errors.New("supervised candidate bytes differ")
	}
	expected, e := os.Stat(binary)
	actual, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if e != nil || err != nil || !os.SameFile(expected, actual) {
		return errors.New("supervised Xray differs from validator")
	}
	for _, c := range rev.Routes() {
		if e = r.waitReady(pid, c.Port, c.Listen); e != nil {
			return e
		}
	}
	return r.checkRunning(pid, rev)
}

func (r *runtimeController) finish(s runtimeState, serving bool) error {
	if e := r.save(s); e != nil {
		return e
	}
	if r.session == nil {
		return nil
	}
	action := "stop"
	if serving {
		action = "confirm"
	}
	if _, _, e := r.session.Do(action); e != nil {
		return fmt.Errorf("state committed; verify supervisor status: %w", e)
	}
	return nil
}

// ReconcileBoot runs after journal replay. Procd may start the manager first;
// an absent supervisor will read the repaired active.json on its own boot.
func ReconcileBoot(root string) error {
	enabled, e := Managed(root)
	if e != nil || !enabled {
		return e
	}
	r := runtimeController{dir: root}
	if e = r.load(); e != nil {
		return e
	}
	r.session, e = supervisor.Dial(root)
	if e != nil {
		if lockErr := supervisor.CheckAbsent(root); lockErr != nil {
			return fmt.Errorf("cannot reconcile supervisor: %w", errors.Join(e, lockErr))
		}
		return nil
	}
	defer r.session.Close()
	return r.reconcile("boot")
}
