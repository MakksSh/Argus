package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDaemonLifecycle(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	t.Setenv("ARGUS_WORKDIR", root)
	if os.Getenv("ARGUS_RUN_DAEMON_TEST") == "1" {
		t.Fatal("wrong worker")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDaemonWorker$")
	cmd.Env = append(os.Environ(), "ARGUS_RUN_DAEMON_TEST=1")
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer cmd.Process.Kill()
	path := filepath.Join(root, "argus.sock")
	until := time.Now().Add(4 * time.Second)
	for {
		st, e := os.Lstat(path)
		if e == nil && st.Mode()&os.ModeSocket != 0 && st.Mode().Perm() == 0600 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("private manager socket not ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if e := run([]string{"status"}); e != nil {
		t.Fatal(e)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if e := os.Symlink(filepath.Dir(root), alias); e != nil {
		t.Fatal(e)
	}
	if e := route(filepath.Join(alias, "state"), []string{"status"}); e == nil {
		t.Fatal("accepted aliased daemon root")
	}
	if e := run([]string{"--offline", "status"}); e == nil {
		t.Fatal("second writer")
	}
	if e := run([]string{"subscription", "import", "--file", "../../testdata/subscriptions/mixed.b64"}); e != nil {
		t.Fatal(e)
	}
	if e := run([]string{"nodes", "list"}); e != nil {
		t.Fatal(e)
	}
	conn, e := net.Dial("unix", path)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte(`{"args":["config","validate","--xray","/bin/false","--file","/tmp/X"]}` + "\n"))
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	if !strings.Contains(string(buf[:n]), "error") {
		t.Fatal("unsafe RPC accepted")
	}
	if e = cmd.Process.Signal(syscall.SIGTERM); e != nil {
		t.Fatal(e)
	}
	if e = cmd.Wait(); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(path); !os.IsNotExist(e) {
		t.Fatal("stale socket")
	}
	if e = run([]string{"--offline", "status"}); e != nil {
		t.Fatal(e)
	}
}
func TestDaemonWorker(t *testing.T) {
	if os.Getenv("ARGUS_RUN_DAEMON_TEST") == "1" {
		if e := run([]string{"daemon"}); e != nil {
			t.Fatal(e)
		}
	}
}
