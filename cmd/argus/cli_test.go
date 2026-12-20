package main

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/MakksSh/Argus/internal/storage"
)

func TestCLIState(t *testing.T) {
	d := filepath.Join(t.TempDir(), "state")
	t.Setenv("ARGUS_WORKDIR", d)
	if err := run([]string{"status"}); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		t.Fatal("lock")
	}
	if run([]string{"status"}) == nil {
		t.Fatal("lock ignored")
	}
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	args := []string{"subscription", "import", "--file", "../../testdata/subscriptions/mixed.b64"}
	if err := run(args); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "data/catalog.json")
	old, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	args[3] = "/dev/null"
	if run(args) == nil {
		t.Fatal("accepted empty")
	}
	now, _ := os.ReadFile(p)
	if !bytes.Equal(old, now) {
		t.Fatal("catalog changed")
	}
	if os.Chmod(d, 0755) != nil || run([]string{"status"}) == nil {
		t.Fatal("unsafe directory accepted")
	}
}

func TestPreviewConcurrentPublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preview.json")
	result := make(chan error, 2)
	for range 2 {
		go func() { result <- storage.PublishPrivate(path, []byte("preview"), false) }()
	}
	if (<-result == nil) == (<-result == nil) {
		t.Fatal("expected exactly one winner")
	}
}

func TestPreviewNotRuntime(t *testing.T) {
	d := filepath.Join(t.TempDir(), "state")
	t.Setenv("ARGUS_WORKDIR", d)
	if e := run([]string{"subscription", "import", "--file", "../../testdata/subscriptions/mixed.b64"}); e != nil {
		t.Fatal(e)
	}
	cat, e := readCatalog(d)
	if e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(d, "alias")
	if e = os.Symlink(filepath.Join(d, "runtime"), link); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{"alias/active.json", "runtime/active.json", "backup/runtime.json"} {
		out := filepath.Join(d, path)
		if run([]string{"config", "generate", "--node", cat.Nodes[0].ID, "--out", out}) == nil {
			t.Fatal("preview published to managed path", path)
		}
		if _, e = os.Stat(out); !os.IsNotExist(e) {
			t.Fatal("managed output created")
		}
	}
}

func TestStatusRejectsSymlinkAncestor(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real")
	alias := filepath.Join(root, "alias")
	if e := os.Mkdir(real, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(real, alias); e != nil {
		t.Fatal(e)
	}
	t.Setenv("ARGUS_WORKDIR", filepath.Join(alias, "state"))
	if run([]string{"status"}) == nil {
		t.Fatal("accepted symlink ancestor")
	}
	if _, e := os.Stat(filepath.Join(real, "state")); !os.IsNotExist(e) {
		t.Fatal("created state through symlink")
	}
}
