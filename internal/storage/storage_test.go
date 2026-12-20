package storage

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateStoreLifecycle(t *testing.T) {
	root := testRoot(t)
	s := openTest(t, root)
	for _, dir := range []string{"config", "data", "runtime", "backup"} {
		assertMode(t, filepath.Join(root, dir), os.ModeDir|0o700)
	}
	assertRead(t, s, "runtime/active.json", "")
	if err := s.Commit(map[string][]byte{
		"config/argus.json":   []byte(" {\"name\":\"synthetic\"}\n"),
		"data/catalog.json":   []byte(`[]`),
		"runtime/active.json": []byte(`null`),
		"backup/runtime.json": []byte(`true`),
	}); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, root)
	assertRead(t, s, "config/argus.json", " {\"name\":\"synthetic\"}\n")
	assertRead(t, s, "data/catalog.json", `[]`)
	assertRead(t, s, "runtime/active.json", `null`)
	assertRead(t, s, "backup/runtime.json", `true`)
	assertMode(t, filepath.Join(root, "config/argus.json"), 0o600)
	if err := s.Commit(map[string][]byte{"runtime/active.json": nil}); err != nil {
		t.Fatal(err)
	}
	assertRead(t, openTest(t, root), "runtime/active.json", "")
}

func testRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	must(t, os.Chmod(root, 0o700))
	return root
}

func openTest(t *testing.T, root string) *Store {
	t.Helper()
	s, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func assertRead(t *testing.T, s *Store, path, want string) {
	t.Helper()
	got, err := s.Read(path)
	if want == "" {
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Read(%q) error = %v; want not exist", path, err)
		}
	} else if err != nil || string(got) != want {
		t.Fatalf("Read(%q) = %q, %v; want %q", path, got, err, want)
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode() != want {
		t.Fatalf("mode %q = %v; want %v", path, info.Mode(), want)
	}
}
