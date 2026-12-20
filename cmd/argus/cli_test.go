package main

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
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
	p := filepath.Join(d, "catalog.json")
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
		go func() { result <- publishPrivate(path, []byte("preview"), false) }()
	}
	if (<-result == nil) == (<-result == nil) {
		t.Fatal("expected exactly one winner")
	}
}
