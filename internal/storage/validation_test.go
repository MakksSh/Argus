package storage

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestUnchangedFilesAreNotRewritten(t *testing.T) {
	root := testRoot(t)
	s := openTest(t, root)
	must(t, s.Commit(map[string][]byte{configPath: []byte(`{}`), catalogPath: []byte(`[]`)}))
	name := filepath.Join(root, configPath)
	oldTime := time.Unix(123456, 0)
	must(t, os.Chtimes(name, oldTime, oldTime))
	before, err := os.Stat(name)
	must(t, err)
	must(t, s.Commit(map[string][]byte{configPath: []byte(`{}`), catalogPath: []byte(`[1]`)}))
	must(t, s.Commit(map[string][]byte{configPath: []byte(`{}`), pendingPath: nil}))
	must(t, s.Commit(nil))
	after, err := os.Stat(name)
	must(t, err)
	if !os.SameFile(before, after) || !after.ModTime().Equal(oldTime) {
		t.Fatal("an unchanged file was rewritten")
	}
	assertRead(t, s, configPath, `{}`)
	assertRead(t, s, catalogPath, `[1]`)
	assertClean(t, root)
}

func TestInvalidBatchMakesNoChanges(t *testing.T) {
	root := testRoot(t)
	s := openTest(t, root)
	must(t, s.Commit(map[string][]byte{configPath: []byte(`{}`)}))
	for _, tc := range []struct {
		path string
		data []byte
	}{
		{catalogPath, []byte(`{`)}, {catalogPath, []byte{}}, {catalogPath, []byte{'"', 0xff, '"'}},
		{"../argus.json", []byte(`null`)}, {"config/../data/catalog.json", nil},
		{"./config/argus.json", nil}, {"config//secrets.json", nil}, {"backup/" + journalName, nil},
		{"backup/" + scratchName, nil}, {"runtime/active.json\x00", nil}, {"/config/secrets.json", nil},
	} {
		if err := s.Commit(map[string][]byte{configPath: []byte(`1`), tc.path: tc.data}); err == nil {
			t.Errorf("unexpectedly accepted change to %q (%d bytes)", tc.path, len(tc.data))
		}
		assertRead(t, s, configPath, `{}`)
		assertRead(t, s, catalogPath, "")
		assertClean(t, root)
		if tc.path != catalogPath {
			if _, err := s.Read(tc.path); err == nil || errors.Is(err, os.ErrNotExist) {
				t.Errorf("Read(%q) error = %v; want invalid path", tc.path, err)
			}
		}
	}
}

func TestPrivateLayoutRejectsUnsafeEntries(t *testing.T) {
	for _, name := range []string{"root-mode", "root-symlink", "ancestor-symlink", "directory-mode", "directory-symlink", "file-mode", "file-symlink", "dangling-symlink", "hard-link", "fifo", "journal-symlink", "scratch-symlink"} {
		t.Run(name, func(t *testing.T) {
			root := testRoot(t)
			s := openTest(t, root)
			target := filepath.Join(root, catalogPath)
			outside := testRoot(t)
			writeFixture(t, outside, "fixture", []byte(`42`))
			fixture := filepath.Join(outside, "fixture")
			dir := filepath.Join(root, "data")
			switch name {
			case "root-mode":
				must(t, os.Chmod(root, 0o755))
			case "root-symlink":
				link := filepath.Join(outside, "link")
				must(t, os.Symlink(root, link))
				root = link + "/"
			case "ancestor-symlink":
				child := filepath.Join(root, "child")
				must(t, os.Mkdir(child, 0o700))
				link := filepath.Join(outside, "link")
				must(t, os.Symlink(root, link))
				root = filepath.Join(link, "child")
			case "directory-mode":
				must(t, os.Chmod(dir, 0o755))
			case "directory-symlink":
				must(t, os.Remove(dir))
				must(t, os.Symlink(outside, dir))
			case "file-mode":
				must(t, os.WriteFile(target, []byte(`42`), 0o600))
				must(t, os.Chmod(target, 0o644))
			case "file-symlink":
				must(t, os.Symlink(fixture, target))
			case "dangling-symlink":
				must(t, os.Symlink(filepath.Join(outside, "absent"), target))
			case "hard-link":
				must(t, os.Link(fixture, target))
			case "fifo":
				must(t, syscall.Mkfifo(target, 0o600))
			case "journal-symlink":
				must(t, os.Symlink(fixture, filepath.Join(root, "backup", journalName)))
			case "scratch-symlink":
				must(t, os.Symlink(fixture, filepath.Join(root, "backup", scratchName)))
			}
			if _, err := Open(root); err == nil || errors.Is(err, os.ErrNotExist) {
				t.Fatalf("Open error = %v; want unsafe layout", err)
			}
			switch name {
			case "file-mode", "file-symlink", "dangling-symlink", "hard-link", "fifo", "directory-mode", "directory-symlink", "root-mode", "journal-symlink":
				if _, err := s.Read(catalogPath); err == nil || errors.Is(err, os.ErrNotExist) {
					t.Fatalf("Read error = %v; want unsafe layout", err)
				}
				if err := s.Commit(map[string][]byte{configPath: []byte(`0`), catalogPath: nil}); err == nil {
					t.Fatal("Commit accepted unsafe layout")
				}
				assertDisk(t, root, configPath, "")
			}
			assertDisk(t, outside, "fixture", `42`)
		})
	}
}

func TestOversizedJournalRefusedWithoutModification(t *testing.T) {
	root := testRoot(t)
	s := openTest(t, root)
	must(t, s.Commit(map[string][]byte{configPath: []byte(`{}`)}))
	name := "backup/" + journalName
	writeFixture(t, root, name, nil)
	must(t, os.Truncate(filepath.Join(root, name), int64(maxJournal)+1))
	if _, err := Open(root); err == nil {
		t.Fatal("accepted oversized journal")
	}
	st, err := os.Stat(filepath.Join(root, name))
	must(t, err)
	if st.Size() != int64(maxJournal)+1 {
		t.Fatal("oversized journal was modified")
	}
	assertDisk(t, root, configPath, `{}`)
}
