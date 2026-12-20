package supervisor_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MakksSh/Argus/internal/supervisor"
	"golang.org/x/sys/unix"
)

func TestRuntimeFlockIsIndependentOfManagerRootFlock(t *testing.T) {
	root := newRoot(t)
	d, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	start(t, root)
	s := connect(t, root)
	command(t, s, "status", "")
	other := start(t, root)
	if err := other.wait(t); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("second supervisor did not respect runtime lock: %v", err)
	}
	path := filepath.Join(root, "runtime", "xray.sock")
	st, err := os.Lstat(path)
	if err != nil || st.Mode() != os.ModeSocket|0600 {
		t.Fatalf("socket is not mode 0600: %v (%v)", st, err)
	}
	command(t, s, "status", "") // Duplicate Serve did not disturb the owner.
}

func TestUnsafeRuntimePathsAreRejected(t *testing.T) {
	t.Run("symlink-root", func(t *testing.T) {
		root := newRoot(t)
		alias := filepath.Join(t.TempDir(), "alias")
		if err := os.Symlink(root, alias); err != nil {
			t.Fatal(err)
		}
		rejectPaths(t, alias)
	})
	t.Run("symlink-runtime", func(t *testing.T) {
		root, target := newRoot(t), newRoot(t)
		rt := filepath.Join(root, "runtime")
		if err := os.Remove(rt); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(target, "runtime"), rt); err != nil {
			t.Fatal(err)
		}
		rejectPaths(t, root)
	})
	t.Run("wrong-directory-mode", func(t *testing.T) {
		root := newRoot(t)
		if err := os.Chmod(filepath.Join(root, "runtime"), 0750); err != nil {
			t.Fatal(err)
		}
		rejectPaths(t, root)
	})
	t.Run("ordinary-file-at-socket-path", func(t *testing.T) {
		root := newRoot(t)
		put(t, root, "xray.sock", "leave me alone")
		rejectPaths(t, root)
		assertContents(t, filepath.Join(root, "runtime", "xray.sock"), "leave me alone")
	})
	t.Run("symlink-at-socket-path", func(t *testing.T) {
		root := newRoot(t)
		put(t, root, "sentinel", "leave me alone")
		path := filepath.Join(root, "runtime", "xray.sock")
		if err := os.Symlink("sentinel", path); err != nil {
			t.Fatal(err)
		}
		rejectPaths(t, root)
		if target, err := os.Readlink(path); err != nil || target != "sentinel" {
			t.Fatalf("socket symlink was disturbed: %q, %v", target, err)
		}
	})
}

func TestUnsafeConfigsAreRejectedWithoutAlteration(t *testing.T) {
	t.Run("boot-wrong-mode", func(t *testing.T) {
		root := newRoot(t)
		put(t, root, "active.json", activeA)
		path := filepath.Join(root, "runtime", "active.json")
		if err := os.Chmod(path, 0640); err != nil {
			t.Fatal(err)
		}
		put(t, root, "pending.json", pendingB)
		if err := start(t, root).wait(t); err == nil || !strings.Contains(err.Error(), "unsafe") {
			t.Fatalf("unsafe active was not rejected: %v", err)
		}
		assertContents(t, path, activeA)
	})
	t.Run("launch-symlink-and-fifo", func(t *testing.T) {
		root := newRoot(t)
		put(t, root, "active.json", activeA)
		pending := filepath.Join(root, "runtime", "pending.json")
		if err := os.Symlink("active.json", pending); err != nil {
			t.Fatal(err)
		}
		start(t, root)
		s := connect(t, root)
		command(t, s, "stage", "")
		refuse(t, s, "launch")
		if err := os.Remove(pending); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mkfifo(pending, 0600); err != nil {
			t.Fatal(err)
		}
		refuse(t, s, "launch")
		command(t, s, "status", "")
		closeSession(t, s)
		command(t, connect(t, root), "status", activeA)
	})
}

func TestWireAllowsOnlyOneSessionAndFixedVerbs(t *testing.T) {
	root := newRoot(t)
	put(t, root, "active.json", activeA)
	put(t, root, "pending.json", pendingB)
	start(t, root)
	s := connect(t, root)
	command(t, s, "stage", "")
	command(t, s, "launch", pendingB)

	// Use a raw second connection to check the wire, bypassing Session.Do's
	// validation. Address it through procfs to stay within sun_path's limit.
	dir, err := os.Open(filepath.Join(root, "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	path := fmt.Sprintf("/proc/self/fd/%d/xray.sock", dir.Fd())
	raw, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := fmt.Fprintln(raw, "launch /private/secret.json"); err != nil {
		t.Fatal(err)
	}
	rd := bufio.NewReader(raw)
	if _, err := rd.ReadString('\n'); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("another peer was served during a staged operation: %v", err)
	}
	closeSession(t, s)
	_ = raw.SetDeadline(time.Now().Add(time.Second))
	line, err := rd.ReadString('\n')
	if err != nil || !strings.Contains(line, "unsupported supervisor command") || strings.Contains(line, "secret.json") {
		t.Fatalf("unsafe command response: %q, %v", line, err)
	}
	raw.Close()
	command(t, connect(t, root), "status", activeA)
}

func TestDialRefusesNonPrivateSocket(t *testing.T) {
	root := newRoot(t)
	start(t, root)
	s := connect(t, root)
	closeSession(t, s)
	if err := os.Chmod(filepath.Join(root, "runtime", "xray.sock"), 0660); err != nil {
		t.Fatal(err)
	}
	if s, err := supervisor.Dial(root); err == nil {
		s.Close()
		t.Fatal("Dial accepted an incorrect socket mode")
	}
}

func rejectPaths(t *testing.T, root string) {
	t.Helper()
	if s, err := supervisor.Dial(root); err == nil {
		s.Close()
		t.Fatal("Dial accepted an unsafe path")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := supervisor.Serve(ctx, root, executable(t)); err == nil {
		t.Fatal("Serve accepted an unsafe path")
	}
}
