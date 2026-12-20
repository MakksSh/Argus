// Package storage provides Argus's private, recoverable JSON file store on Linux.
// The caller must hold the root flock during Open and all access, and must not
// mutate managed paths independently. Raw filesystem readers can observe partial
// materialization of a transaction; readers requiring a consistent view must
// hold the lock and successfully Open the store first.
package storage

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// This order is part of the v1 journal format; do not reorder the array.
var paths = [...]string{
	"config/argus.json", "config/secrets.json",
	"data/catalog.json", "data/state.json",
	"runtime/active.json", "runtime/previous.json", "runtime/pending.json",
	"backup/catalog.json", "backup/runtime.json",
}

var folders = [...]string{"config", "data", "runtime", "backup"}

const backupFolder = len(folders) - 1

var errReopen = errors.New("storage requires a successful Open before further access")

type Store struct {
	root     string
	identity os.FileInfo
	mu       sync.Mutex
	blocked  bool
}

type dirs [len(folders)]*os.File

// Open checks the existing private root, initializes its layout, and finishes
// any durably published transaction. A malformed journal is left untouched,
// along with all managed files. No descriptor is retained by the store.
func Open(root string) (*Store, error) {
	root, err := absoluteRoot(root)
	if err != nil {
		return nil, err
	}
	r, err := openRoot(root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	identity, err := r.Stat()
	if err != nil {
		return nil, err
	}
	d, err := openDirs(r, true)
	if err != nil {
		return nil, err
	}
	defer d.close()
	pending, err := loadJournal(d[backupFolder])
	if err != nil {
		return nil, fmt.Errorf("load storage journal: %w", err)
	}
	// Validate the full layout before creating directories, cleaning abandoned
	// scratch files, or replaying any participant.
	for _, f := range d {
		if f != nil {
			if _, err := exists(f, scratchName); err != nil {
				return nil, err
			}
		}
	}
	for id := range paths {
		f, name := d.location(id)
		if f != nil {
			if _, err := exists(f, name); err != nil {
				return nil, err
			}
		}
	}
	for i, f := range d {
		if f != nil {
			continue
		}
		if err := syscall.Mkdirat(int(r.Fd()), folders[i], 0o700); err != nil {
			return nil, fmt.Errorf("create directory %s: %w", folders[i], err)
		}
		d[i], err = openDir(r, folders[i])
		if err != nil {
			return nil, err
		}
	}
	// Also sync a layout that may have been created by an interrupted Open.
	if err := r.Sync(); err != nil {
		return nil, err
	}
	backup := d[backupFolder]
	if len(pending) > 0 {
		// The previous process may have died just after renaming the journal,
		// before syncing backup/. Make it durable before touching any target.
		if err := backup.Sync(); err != nil {
			return nil, err
		}
	}
	for _, f := range d {
		found, err := exists(f, scratchName)
		if err != nil {
			return nil, err
		}
		if found {
			if err := remove(f, scratchName); err != nil {
				return nil, err
			}
		}
	}
	if len(pending) > 0 {
		if err := d.materialize(pending, nil); err != nil {
			return nil, fmt.Errorf("replay storage journal: %w", err)
		}
		if err := remove(backup, journalName); err != nil {
			return nil, err
		}
	}
	return &Store{root: root, identity: identity}, nil
}

func (s *Store) openRoot() (*os.File, error) {
	r, err := openRoot(s.root)
	if err != nil {
		return nil, err
	}
	info, err := r.Stat()
	if err != nil || !os.SameFile(s.identity, info) {
		r.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("storage root was replaced")
	}
	return r, nil
}

func openDirs(r *os.File, allowMissing bool) (dirs, error) {
	var d dirs
	for i, name := range folders {
		f, err := openDir(r, name)
		if err != nil && !(allowMissing && errors.Is(err, os.ErrNotExist)) {
			d.close()
			return dirs{}, err
		}
		d[i] = f
	}
	return d, nil
}

func (d *dirs) close() {
	for _, f := range d {
		if f != nil {
			f.Close()
		}
	}
}

func (d *dirs) location(id int) (*os.File, string) {
	folder, name, _ := strings.Cut(paths[id], "/")
	return d[slices.Index(folders[:], folder)], name
}

func exists(dir *os.File, name string) (bool, error) {
	f, err := openFile(dir, name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, f.Close()
}

func (s *Store) access() (dirs, error) {
	if s.blocked {
		return dirs{}, errReopen
	}
	r, err := s.openRoot()
	if err != nil {
		return dirs{}, err
	}
	defer r.Close()
	d, err := openDirs(r, false)
	if err != nil {
		return dirs{}, err
	}
	found, err := exists(d[backupFolder], journalName)
	if err != nil || found {
		d.close()
		if err != nil {
			return dirs{}, err
		}
		return dirs{}, errReopen
	}
	return d, nil
}

// Read returns the exact bytes of an allowed file; it does not interpret JSON.
// Missing files return an error matching os.ErrNotExist.
func (s *Store) Read(path string) ([]byte, error) {
	id := slices.Index(paths[:], path)
	if id < 0 {
		return nil, fmt.Errorf("unsupported storage path")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.access()
	if err != nil {
		return nil, err
	}
	defer d.close()
	dir, name := d.location(id)
	f, err := openFile(dir, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimited(f, maxPayload)
}

// Commit durably publishes an atomic, recoverable batch. nil deletes a file;
// non-nil bytes must be valid JSON and are stored unchanged. The aggregate
// changed JSON and any one file are limited to 32 MiB. Byte-identical files and absent deletions are not
// rewritten. Before journal publication an error leaves managed files unchanged;
// after publication an error can mean the batch will commit on the next Open.
// If staging or applying fails, discard this handle and Open again under lock.
func (s *Store) Commit(changes map[string][]byte) error {
	return s.commit(changes, nil)
}

type phase uint8

const (
	journalStaged phase = iota
	journalPublished
	targetStaged
	targetApplied
)

// checkpoint is nil in production; tests can exit a subprocess at durable
// boundaries without substituting mocks for any filesystem operation.
func (s *Store) commit(changes map[string][]byte, checkpoint func(phase)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for path := range changes {
		if !slices.Contains(paths[:], path) {
			return fmt.Errorf("unsupported storage path")
		}
	}
	d, err := s.access()
	if err != nil {
		return err
	}
	defer d.close()
	var batch []change
	total := 0
	for id, path := range paths {
		data, ok := changes[path]
		if !ok {
			continue
		}
		if len(data) > maxPayload || (data != nil && !validJSON(data)) {
			return fmt.Errorf("invalid JSON or storage size limit exceeded for %s", path)
		}
		c := change{id: id, data: data}
		same, err := d.matches(c)
		if err != nil {
			return err
		}
		if !same {
			if len(data) > maxPayload-total {
				return fmt.Errorf("transaction exceeds the %d-byte storage limit", maxPayload)
			}
			total += len(data)
			batch = append(batch, c)
		}
	}
	if len(batch) == 0 {
		return nil
	}

	s.blocked = true
	backup := d[backupFolder]
	if err := stage(backup, encodeJournal(batch)); err != nil {
		return fmt.Errorf("stage storage journal: %w", err)
	}
	if checkpoint != nil {
		checkpoint(journalStaged)
	}
	if err := publish(backup, journalName); err != nil {
		return fmt.Errorf("publish storage journal: %w", err)
	}
	if checkpoint != nil {
		checkpoint(journalPublished)
	}
	if err := d.materialize(batch, checkpoint); err != nil {
		return fmt.Errorf("apply storage journal: %w", err)
	}
	if err := remove(backup, journalName); err != nil {
		return err
	}
	s.blocked = false
	return nil
}

func (d *dirs) matches(c change) (bool, error) {
	dir, name := d.location(c.id)
	f, err := openFile(dir, name)
	if errors.Is(err, os.ErrNotExist) {
		return c.data == nil, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	if c.data == nil {
		return false, nil
	}
	info, err := f.Stat()
	if err != nil || info.Size() != int64(len(c.data)) {
		return false, err
	}
	old, err := io.ReadAll(io.LimitReader(f, int64(len(c.data))+1))
	return bytes.Equal(old, c.data), err
}

func (d *dirs) materialize(batch []change, checkpoint func(phase)) error {
	for _, c := range batch {
		dir, name := d.location(c.id)
		same, err := d.matches(c)
		if err != nil {
			return err
		}
		switch {
		case same:
			// A previous rename/unlink can be visible but unsynced after a
			// crash. Sync even a matching target before retiring the journal.
			err = dir.Sync()
		case c.data == nil:
			err = remove(dir, name)
		default:
			if err = stage(dir, c.data); err == nil {
				if checkpoint != nil {
					checkpoint(targetStaged)
				}
				err = publish(dir, name)
			}
		}
		if err != nil {
			return err
		}
		if checkpoint != nil {
			checkpoint(targetApplied)
		}
	}
	return nil
}
