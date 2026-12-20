package supervisor_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MakksSh/Argus/internal/supervisor"
	"golang.org/x/sys/unix"
)

const activeA = "{\"fixture\":\"A\"}\n"
const pendingB = "{\"fixture\":\"B\"}\n"
const pendingC = "{\"fixture\":\"C\"}\n"
const ignoresTerm = "{\"fixture\":\"ignore-term\"}\n"
const checksEnv = "{\"fixture\":\"check-env\"}\n"

var configEnvKeys = []string{"xray.location.confdir", "XRAY_LOCATION_CONFDIR", "xray.location.config", "XRAY_LOCATION_CONFIG"}

// The test executable doubles as a single foreground child; no scripts, network,
// package installation, or substitute manager are involved.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "run":
			if !slices.Equal(os.Args[1:], []string{"run", "-config", "stdin:", "-format", "json"}) {
				os.Exit(21)
			}
			b, err := os.ReadFile("/proc/self/fd/0")
			if err != nil {
				os.Exit(22)
			}
			switch string(b) {
			case activeA, pendingB, pendingC:
			case ignoresTerm:
				signal.Ignore(syscall.SIGTERM)
			case checksEnv:
				for _, key := range configEnvKeys {
					if os.Getenv(key) != "" {
						os.Exit(25)
					}
				}
				// Close the inherited descriptor here to acknowledge validation.
				_ = unix.Close(0)
			default:
				os.Exit(23)
			}
			for {
				time.Sleep(time.Hour)
			}
		case "serve-fixture":
			if err := supervisor.Serve(context.Background(), os.Args[2], os.Args[0]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(24)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

func TestBootUsesOnlyStandaloneActive(t *testing.T) {
	root := newRoot(t)
	put(t, root, "active.json", activeA)
	put(t, root, "pending.json", pendingB)
	start(t, root)
	s := connect(t, root)
	pid, digest, err := s.Do("status")
	if err != nil || pid <= 0 || digest != checksum(activeA) {
		t.Fatalf("boot status = (%d, %q, %v), want a child running active.json", pid, digest, err)
	}
	// The fixture rejects a wrong argv, wrong fd, or unusable bytes by exiting.
	time.Sleep(50 * time.Millisecond)
	if pid2, digest2, err := s.Do("status"); err != nil || pid2 != pid || digest2 != digest {
		t.Fatalf("child did not keep running: (%d, %q, %v)", pid2, digest2, err)
	}
}

func TestStageRetriesDisconnectRestoreCurrentActive(t *testing.T) {
	root := newRoot(t)
	put(t, root, "active.json", activeA)
	put(t, root, "pending.json", pendingB)
	start(t, root)
	s := connect(t, root)
	original := command(t, s, "status", activeA)
	refuse(t, s, "launch")
	refuse(t, s, "stage /tmp/ignored")
	command(t, s, "stage", "")
	candidate := command(t, s, "launch", pendingB)
	if candidate == original {
		t.Fatal("stage did not replace the child")
	}
	refuse(t, s, "confirm")
	command(t, s, "stage", "")
	// Repeated stage while idle must not forget the original running flag.
	command(t, s, "stage", "")
	command(t, s, "launch", pendingB)
	put(t, root, "active.json", pendingC)
	refuse(t, s, "confirm")
	closeSession(t, s)
	s = connect(t, root)
	command(t, s, "status", pendingC)
	assertContents(t, filepath.Join(root, "runtime", "pending.json"), pendingB)
	assertContents(t, filepath.Join(root, "runtime", "active.json"), pendingC)
}

func TestIdleDisconnectStopsCandidateAndNewSessionCanStart(t *testing.T) {
	root := newRoot(t)
	put(t, root, "pending.json", pendingB)
	r := start(t, root)
	s := connect(t, root)
	command(t, s, "status", "") // Boot never launches pending.
	command(t, s, "stage", "")
	command(t, s, "launch", pendingB)
	put(t, root, "active.json", pendingB)
	closeSession(t, s)
	s = connect(t, root)
	command(t, s, "status", "") // Still off, even though active now exists.
	command(t, s, "stage", "")
	command(t, s, "launch", pendingB)
	command(t, s, "confirm", pendingB)
	closeSession(t, s)
	s = connect(t, root)
	command(t, s, "stage", "")
	command(t, s, "launch", pendingB)
	command(t, s, "stop", "")
	closeSession(t, s)
	s = connect(t, root)
	command(t, s, "status", "") // Explicit stop cancels a running rollback.
	command(t, s, "stage", "")
	command(t, s, "launch", pendingB)
	command(t, s, "confirm", pendingB)
	r.cancel()
	if err := r.wait(t); err != nil {
		t.Fatal(err)
	}
	start(t, root)
	command(t, connect(t, root), "status", pendingB) // Stop is not persisted.
}

func TestConfirmedExitFailsServeButCandidateExitDoesNot(t *testing.T) {
	root := newRoot(t)
	put(t, root, "active.json", activeA)
	put(t, root, "pending.json", pendingB)
	r := start(t, root)
	s := connect(t, root)
	command(t, s, "stage", "")
	killChild(t, command(t, s, "launch", pendingB))
	refuse(t, s, "confirm")
	command(t, s, "status", "")
	command(t, s, "stage", "")
	pid := command(t, s, "launch", pendingB)
	put(t, root, "active.json", pendingB)
	if got := command(t, s, "confirm", pendingB); got != pid {
		t.Fatalf("confirm changed pid from %d to %d", pid, got)
	}
	closeSession(t, s)
	s = connect(t, root)
	if got := command(t, s, "status", pendingB); got != pid {
		t.Fatalf("confirm did not survive close: %d != %d", pid, got)
	}
	killChild(t, pid)
	if err := r.wait(t); err == nil || !strings.Contains(err.Error(), "confirmed Xray process exited unexpectedly") {
		t.Fatalf("unexpected Serve result: %v", err)
	}
}

func TestXrayCannotInheritAnotherConfigLocation(t *testing.T) {
	root := newRoot(t)
	put(t, root, "active.json", checksEnv)
	for _, key := range configEnvKeys {
		t.Setenv(key, root)
	}
	start(t, root)
	s := connect(t, root)
	pid := command(t, s, "status", checksEnv)
	deadline := time.Now().Add(time.Second)
	for {
		_, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/0", pid))
		if os.IsNotExist(err) {
			break
		}
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("child did not finish checking the config env: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	command(t, s, "status", checksEnv)
}

func TestLaunchedBytesStayImmutable(t *testing.T) {
	root := newRoot(t)
	put(t, root, "active.json", activeA)
	start(t, root)
	s := connect(t, root)
	pid := command(t, s, "status", activeA)
	path := filepath.Join(root, "runtime", "active.json")
	if err := os.WriteFile(path, []byte(pendingB), 0600); err != nil {
		t.Fatal(err)
	}
	put(t, root, "active.json", pendingC)
	assertContents(t, fmt.Sprintf("/proc/%d/fd/0", pid), activeA)
	if got := command(t, s, "status", activeA); got != pid {
		t.Fatalf("unexpected replacement: %d != %d", pid, got)
	}
}

func TestCanceledWithConnectedIdlePeerKillsChildAndRemovesSocket(t *testing.T) {
	root := newRoot(t)
	put(t, root, "active.json", ignoresTerm)
	r := start(t, root)
	s := connect(t, root)
	pid := command(t, s, "status", ignoresTerm)
	// Wait until the child has actually installed SIGTERM ignore.
	deadline := time.Now().Add(time.Second)
	for {
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			t.Fatal(err)
		}
		var ignored uint64
		for line := range strings.SplitSeq(string(status), "\n") {
			if strings.HasPrefix(line, "SigIgn:") {
				_, _ = fmt.Sscanf(line, "SigIgn: %x", &ignored)
			}
		}
		if ignored&(1<<(syscall.SIGTERM-1)) != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child did not configure SIGTERM ignore")
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.cancel()
	if err := r.wait(t); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); !os.IsNotExist(err) {
		t.Fatalf("child was not reaped: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "runtime", "xray.sock")); !os.IsNotExist(err) {
		t.Fatalf("socket was not removed: %v", err)
	}
	refuse(t, s, "status")
}

func TestChildDiesWithSupervisorProcess(t *testing.T) {
	root := newRoot(t)
	put(t, root, "active.json", activeA)
	binary := executable(t)
	cmd := exec.Command(binary, "serve-fixture", root)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pid := command(t, connect(t, root), "status", activeA)
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	defer unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0) // Clean up if the assertion fails.
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("supervisor was not killed")
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(poll, 2000)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n != 1 || poll[0].Revents&(unix.POLLIN|unix.POLLHUP) == 0 {
			t.Fatalf("Xray survived its supervisor: (%d, %v)", n, err)
		}
		break
	}
	// A replacement supervisor can clean the real stale socket and boot active.
	start(t, root)
	command(t, connect(t, root), "status", activeA)
}

func command(t *testing.T, s *supervisor.Session, verb, want string) int {
	t.Helper()
	pid, digest, err := s.Do(verb)
	if err != nil || want == "" && (pid != 0 || digest != "") || want != "" && (pid <= 0 || digest != checksum(want)) {
		t.Fatalf("%s: (%d, %q, %v), want identity of %q", verb, pid, digest, err, want)
	}
	return pid
}

func refuse(t *testing.T, s *supervisor.Session, verb string) {
	t.Helper()
	if _, _, err := s.Do(verb); err == nil {
		t.Fatalf("unexpected success: %q", verb)
	}
}

func closeSession(t *testing.T, s *supervisor.Session) {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func killChild(t *testing.T, pid int) {
	t.Helper()
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil {
		t.Fatal(err)
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(poll, 1000)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n != 1 {
			t.Fatalf("waiting for child death: (%d, %v)", n, err)
		}
		break
	}
}

func assertContents(t *testing.T, path, want string) {
	t.Helper()
	if got, err := os.ReadFile(path); err != nil || string(got) != want {
		t.Fatalf("read %s: got %q (%v), want %q", path, got, err, want)
	}
}

func newRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "runtime"), 0700); err != nil {
		t.Fatal(err)
	}
	return root
}

func put(t *testing.T, root, name, data string) {
	t.Helper()
	path := filepath.Join(root, "runtime", name)
	if err := os.WriteFile(path+".tmp", []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
}

type runningService struct {
	cancel  context.CancelFunc
	done    chan struct{}
	err     error
	checked bool
}

func start(t *testing.T, root string) *runningService {
	t.Helper()
	binary := executable(t)
	ctx, cancel := context.WithCancel(context.Background())
	r := &runningService{cancel: cancel, done: make(chan struct{})}
	go func() {
		r.err = supervisor.Serve(ctx, root, binary)
		close(r.done)
	}()
	t.Cleanup(func() {
		cancel()
		if !r.checked {
			if err := r.wait(t); err != nil {
				t.Errorf("Serve: %v", err)
			}
		}
	})
	return r
}

func (r *runningService) wait(t *testing.T) error {
	t.Helper()
	select {
	case <-r.done:
		r.checked = true
		return r.err
	case <-time.After(4 * time.Second):
		t.Fatal("Serve did not return")
		return nil
	}
}

func executable(t *testing.T) string {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return binary
}

func connect(t *testing.T, root string) *supervisor.Session {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s, err := supervisor.Dial(root)
		if err == nil {
			t.Cleanup(func() { _ = s.Close() })
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("Dial: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func checksum(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
