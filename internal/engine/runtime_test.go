//go:build linux

package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MakksSh/Argus/internal/subscription"
)

const (
	runtimeNodeA = "0123456789abcdef01234567"
	runtimeNodeB = "89abcdef0123456789abcdef"
	runtimeNodeC = "23456789abcdef0123456789"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 6 && os.Args[1] == "run" && os.Args[3] == "stdin:" {
		if runtimeFakeXray("/proc/self/fd/0") != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) == 4 && os.Args[1] == "run" && os.Args[2] == "-config" {
		if err := runtimeFakeXray(os.Args[3]); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runtimeFakeXray(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cfg subscription.Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	var outbound struct {
		Settings struct {
			VNext []struct{ Port int }
		}
	}
	if err := json.Unmarshal(cfg.Outbounds[0], &outbound); err != nil {
		return err
	}
	if len(outbound.Settings.VNext) != 1 {
		return errors.New("test outbound needs one VLESS endpoint")
	}
	marker := map[int]string{10001: "fake-a", 10002: "fake-b", 10003: "no-listener"}[outbound.Settings.VNext[0].Port]
	if marker == "no-listener" {
		time.Sleep(time.Minute)
		return nil
	}
	inbound := cfg.Inbounds[0]
	listener, err := net.Listen("tcp", net.JoinHostPort(inbound.Listen, strconv.Itoa(inbound.Port)))
	if err != nil {
		return err
	}
	defer listener.Close()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		_, _ = io.WriteString(conn, marker)
		_ = conn.Close()
	}
}

func runtimeFixture(t *testing.T) (string, int) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARGUS_XRAY", binary)
	data, err := json.Marshal(struct {
		Nodes []subscription.Node `json:"nodes"`
	}{Nodes: []subscription.Node{
		runtimeVLESSNode(runtimeNodeA, 10001),
		runtimeVLESSNode(runtimeNodeB, 10002),
		runtimeVLESSNode(runtimeNodeC, 10003),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicPrivateWrite(filepath.Join(dir, "catalog.json"), data); err != nil {
		t.Fatal(err)
	}
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := socket.Addr().(*net.TCPAddr).Port
	_ = socket.Close()
	t.Cleanup(func() {
		if err := runtimeDispatch(dir, []string{"stop"}, runtimeAcceptConfig, runtimeNoTraffic); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	return dir, port
}

func runtimeVLESSNode(id string, endpoint int) subscription.Node {
	return subscription.Node{ID: id, Protocol: "vless", Outbound: json.RawMessage(fmt.Sprintf(
		`{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}]}]}}`, endpoint))}
}

func runtimeAcceptConfig(_, path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0600 {
		return errors.New("validation path is not private")
	}
	return nil
}

func runtimeNoTraffic(_ int, _ string) error { return nil }

func runtimeReadMarker(port int) (string, error) {
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	data, err := io.ReadAll(conn)
	return string(data), err
}

func runtimeApplyArgs(node string, port int) []string {
	return []string{"apply", "--node", node, "--port", strconv.Itoa(port)}
}

func TestRuntimeApplyFirstTrafficFailureLeavesNoListener(t *testing.T) {
	dir, port := runtimeFixture(t)
	checked := false
	check := func(gotPort int, relay string) error {
		if gotPort != port || relay != "127.0.0.1" {
			t.Fatalf("traffic check address: port=%d relay=%s", gotPort, relay)
		}
		marker, err := runtimeReadMarker(port)
		if err != nil || marker != "fake-a" {
			t.Errorf("candidate was not serving before traffic check: %q, %v", marker, err)
		}
		checked = true
		return errors.New("synthetic-sensitive-check-detail")
	}
	err := runtimeDispatch(dir, runtimeApplyArgs(runtimeNodeA, port), runtimeAcceptConfig, check)
	if !checked || err == nil || err.Error() != "candidate Xray traffic check failed" {
		t.Fatalf("expected sanitized failure after actual candidate startup; checked=%t err=%v", checked, err)
	}
	if marker, err := runtimeReadMarker(port); err == nil {
		t.Fatalf("first failure left a listener: %q", marker)
	}
	if err := runtimeDispatch(dir, []string{"start"}, runtimeAcceptConfig, runtimeNoTraffic); err == nil {
		t.Fatal("first failure created a confirmed snapshot")
	}
}

func TestRuntimeRestoresAndKeepsConfirmedRollback(t *testing.T) {
	dir, port := runtimeFixture(t)
	var checked []string
	reject := ""
	check := func(port int, _ string) error {
		marker, err := runtimeReadMarker(port)
		if err != nil {
			return err
		}
		checked = append(checked, marker)
		if marker == reject {
			return errors.New("failed synthetic check")
		}
		return nil
	}
	call := func(args ...string) error { return runtimeDispatch(dir, args, runtimeAcceptConfig, check) }
	wantChecks := func(want string) {
		t.Helper()
		if got := fmt.Sprint(checked); got != want {
			t.Fatalf("checks=%s, want %s", got, want)
		}
		checked = nil
	}
	wantLive := func(want string) {
		t.Helper()
		if marker, err := runtimeReadMarker(port); marker != want || err != nil {
			t.Fatalf("live marker=%q err=%v, want %q", marker, err, want)
		}
	}
	if err := call(runtimeApplyArgs(runtimeNodeA, port)...); err != nil {
		t.Fatal(err)
	}
	wantChecks("[fake-a]")
	wantLive("fake-a")
	first := runtimeStatus(t, dir)
	if first["state"] != "running" || first["pid"] == "0" || first["node"] != runtimeNodeA || first["port"] != strconv.Itoa(port) {
		t.Fatalf("initial status: %v", first)
	}
	if err := call(runtimeApplyArgs(runtimeNodeA, port)...); err != nil {
		t.Fatal(err)
	}
	wantChecks("[]")
	wantLive("fake-a")
	if after := runtimeStatus(t, dir); !reflect.DeepEqual(first, after) {
		t.Fatalf("identical apply changed live runtime: before=%v after=%v", first, after)
	}
	reject = "fake-b"
	if err := call(runtimeApplyArgs(runtimeNodeB, port)...); err == nil {
		t.Fatal("failed candidate accepted")
	}
	wantChecks("[fake-b fake-a]")
	wantLive("fake-a")
	if err := call("rollback"); err == nil {
		t.Fatal("failed candidate became rollback history")
	}
	reject = ""
	if err := call(runtimeApplyArgs(runtimeNodeB, port)...); err != nil {
		t.Fatal(err)
	}
	wantChecks("[fake-b]")
	wantLive("fake-b")
	if err := call("rollback"); err != nil {
		t.Fatal(err)
	}
	wantChecks("[fake-a]")
	wantLive("fake-a")
	if err := call("stop"); err != nil {
		t.Fatal(err)
	}
	if marker, err := runtimeReadMarker(port); err == nil {
		t.Fatalf("stop left a listener: %q", marker)
	}
	if err := os.Remove(filepath.Join(dir, "data/catalog.json")); err != nil {
		t.Fatal(err)
	}
	if err := call("start"); err != nil {
		t.Fatal(err)
	}
	wantChecks("[fake-a]")
	wantLive("fake-a")
	beforeRestart := runtimeStatus(t, dir)
	if err := call("restart"); err != nil {
		t.Fatal(err)
	}
	wantChecks("[fake-a]")
	if after := runtimeStatus(t, dir); after["node"] != beforeRestart["node"] || after["pid"] == beforeRestart["pid"] {
		t.Fatalf("restart did not replace only the process: before=%v after=%v", beforeRestart, after)
	}
	if err := call("test"); err != nil {
		t.Fatal(err)
	}
	wantChecks("[fake-a]")
}

func runtimeStatus(t *testing.T, dir string) map[string]string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	out := os.Stdout
	os.Stdout = writer
	err = runtimeDispatch(dir, []string{"status"}, runtimeAcceptConfig, runtimeNoTraffic)
	os.Stdout = out
	_ = writer.Close()
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	status := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" {
			t.Fatalf("status was not key=value: %q", line)
		}
		status[key] = value
	}
	return status
}

func TestRuntimeReportsRecoveryFailureAndKeepsConfirmedSnapshot(t *testing.T) {
	dir, port := runtimeFixture(t)
	if err := runtimeDispatch(dir, runtimeApplyArgs(runtimeNodeA, port), runtimeAcceptConfig, runtimeNoTraffic); err != nil {
		t.Fatal(err)
	}
	var checked []string
	fail := func(port int, _ string) error {
		marker, err := runtimeReadMarker(port)
		if err != nil {
			t.Errorf("traffic check ran without an owned listener: %v", err)
		}
		checked = append(checked, marker)
		return errors.New("synthetic traffic failure")
	}
	err := runtimeDispatch(dir, runtimeApplyArgs(runtimeNodeB, port), runtimeAcceptConfig, fail)
	if err == nil || !strings.Contains(err.Error(), "recovery failed") || !reflect.DeepEqual(checked, []string{"fake-b", "fake-a"}) {
		t.Fatalf("expected candidate failure and exactly one failed recovery check: checks=%v err=%v", checked, err)
	}
	if marker, err := runtimeReadMarker(port); err == nil {
		t.Fatalf("failed recovery left a live listener: %q", marker)
	}
	if status := runtimeStatus(t, dir); status["state"] != "stopped" || status["node"] != runtimeNodeA {
		t.Fatalf("failed recovery lost the confirmed snapshot: %v", status)
	}
	if err := runtimeDispatch(dir, []string{"start"}, runtimeAcceptConfig, runtimeNoTraffic); err != nil {
		t.Fatal(err)
	}
	if marker, err := runtimeReadMarker(port); marker != "fake-a" || err != nil {
		t.Fatalf("confirmed snapshot could not be manually started: %q %v", marker, err)
	}
}

func TestRuntimeValidationAndUnsupportedInputPreserveServingProcess(t *testing.T) {
	dir, port := runtimeFixture(t)
	if err := runtimeDispatch(dir, runtimeApplyArgs(runtimeNodeA, port), runtimeAcceptConfig, runtimeNoTraffic); err != nil {
		t.Fatal(err)
	}
	before := runtimeStatus(t, dir)
	check := func(int, string) error {
		t.Error("an invalid candidate reached the traffic check")
		return nil
	}
	validationCalls := 0
	validate := func(string, string) error {
		validationCalls++
		return errors.New("synthetic-sensitive-validation-detail")
	}
	for _, option := range [][]string{{"--listen", "0.0.0.0"}, {"--udp-address", "::1"}, {"--bogus-secret-option"}} {
		err := runtimeDispatch(dir, append(runtimeApplyArgs(runtimeNodeB, port), option...), validate, check)
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("invalid runtime option must be rejected without exposing raw input: %v", err)
		}
	}
	if validationCalls != 0 {
		t.Fatalf("unsupported options reached Xray validation %d times", validationCalls)
	}
	err := runtimeDispatch(dir, runtimeApplyArgs(runtimeNodeB, port), validate, check)
	if validationCalls != 1 || err == nil || err.Error() != "Xray configuration validation failed" {
		t.Fatalf("expected sanitized configuration validation failure: calls=%d err=%v", validationCalls, err)
	}
	if after := runtimeStatus(t, dir); !reflect.DeepEqual(before, after) {
		t.Fatalf("validation failure changed serving process: before=%v after=%v", before, after)
	}
}

func TestRuntimeReadinessTimeoutRestoresWithoutProbingCandidate(t *testing.T) {
	dir, port := runtimeFixture(t)
	if err := runtimeDispatch(dir, runtimeApplyArgs(runtimeNodeA, port), runtimeAcceptConfig, runtimeNoTraffic); err != nil {
		t.Fatal(err)
	}
	checks := 0
	check := func(port int, _ string) error {
		checks++
		if marker, err := runtimeReadMarker(port); marker != "fake-a" || err != nil {
			t.Errorf("traffic check did not run against restored runtime: %q, %v", marker, err)
		}
		return nil
	}
	started := time.Now()
	err := runtimeDispatch(dir, runtimeApplyArgs(runtimeNodeC, port), runtimeAcceptConfig, check)
	if err == nil || err.Error() != "Xray SOCKS readiness timed out; previous configuration restored and checked" || checks != 1 {
		t.Fatalf("expected timeout followed by a single restoration check: checks=%d err=%v", checks, err)
	}
	if elapsed := time.Since(started); elapsed > runtimeReadyTimeout+4*time.Second {
		t.Fatalf("readiness failure did not finish in time: %s", elapsed)
	}
}

func TestRuntimeRejectsOccupiedPortAndDoesNotSignalAnotherPID(t *testing.T) {
	dir, _ := runtimeFixture(t)
	protected, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer protected.Close()
	port := protected.Addr().(*net.TCPAddr).Port
	check := func(int, string) error {
		t.Error("an unrelated listener was given to the traffic checker")
		return nil
	}
	err = runtimeDispatch(dir, runtimeApplyArgs(runtimeNodeA, port), runtimeAcceptConfig, check)
	if err == nil || err.Error() != "SOCKS TCP port is unavailable" {
		t.Fatalf("expected occupied port to be diagnosed, got %v", err)
	}
	// An interrupted journal with a recycled PID is not ownership evidence.
	r := runtimeController{dir: dir}
	if err := r.save(runtimeState{Process: &runtimeLaunch{Token: strings.Repeat("a", 32), PID: os.Getpid()}, Pending: &runtimePending{}}); err != nil {
		t.Fatal(err)
	}
	if err := runtimeDispatch(dir, []string{"stop"}, runtimeAcceptConfig, check); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp4", protected.Addr().String(), time.Second)
	if err != nil {
		t.Fatal("stop interfered with unrelated listener:", err)
	}
	_ = conn.Close()
	if status := runtimeStatus(t, dir); status["state"] != "stopped" || status["pid"] != "0" {
		t.Fatalf("stale state not cleared: %v", status)
	}
}

func TestRuntimeIdenticalArgvWithoutLaunchLeaseIsNotOwned(t *testing.T) {
	dir, port := runtimeFixture(t)
	rev, err := runtimeCandidate(dir, runtimeApplyArgs(runtimeNodeA, port)[1:])
	if err != nil {
		t.Fatal(err)
	}
	r := runtimeController{dir: dir}
	launch := &runtimeLaunch{Token: strings.Repeat("a", 32)}
	path := r.configPath(launch)
	if err := atomicPrivateWrite(path, rev.Config); err != nil {
		t.Fatal(err)
	}
	other := exec.Command(os.Getenv("ARGUS_XRAY"), "run", "-config", path)
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = other.Process.Kill()
		_ = other.Wait()
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if marker, err := runtimeReadMarker(port); marker == "fake-a" && err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("external process never began serving")
		}
		time.Sleep(15 * time.Millisecond)
	}
	launch.PID = other.Process.Pid
	if err := r.save(runtimeState{Process: launch, Pending: &runtimePending{}}); err != nil {
		t.Fatal(err)
	}
	if err := runtimeDispatch(dir, []string{"stop"}, runtimeAcceptConfig, runtimeNoTraffic); err != nil {
		t.Fatal(err)
	}
	if marker, err := runtimeReadMarker(port); marker != "fake-a" || err != nil {
		t.Fatalf("stop signaled a process that did not inherit the Argus lease: %q, %v", marker, err)
	}
}

func TestRuntimeInterruptedChangeRecoversLastConfirmed(t *testing.T) {
	for _, haveConfirmed := range []bool{false, true} {
		name := "first-launch"
		if haveConfirmed {
			name = "restore-confirmed"
		}
		t.Run(name, func(t *testing.T) {
			dir, port := runtimeFixture(t)
			if haveConfirmed {
				if err := runtimeDispatch(dir, runtimeApplyArgs(runtimeNodeA, port), runtimeAcceptConfig, runtimeNoTraffic); err != nil {
					t.Fatal(err)
				}
			}
			worker := exec.Command(os.Args[0], "-test.run=^TestRuntimeCrashWorker$")
			worker.Env = append(os.Environ(), "ARGUS_RUNTIME_TEST_DIR="+dir, "ARGUS_RUNTIME_TEST_PORT="+strconv.Itoa(port))
			if err := worker.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if worker.ProcessState == nil {
					_ = worker.Process.Kill()
					_ = worker.Wait()
				}
			})
			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, err := os.Stat(filepath.Join(dir, "ready-to-interrupt")); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("worker never reached the candidate traffic check")
				}
				time.Sleep(15 * time.Millisecond)
			}
			if err := worker.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = worker.Wait()
			if marker, err := runtimeReadMarker(port); marker != "fake-b" || err != nil {
				t.Fatalf("unconfirmed process did not outlive interrupted CLI: %q %v", marker, err)
			}
			if status := runtimeStatus(t, dir); status["state"] != "recovery-required" || status["pid"] != "0" || status["node"] == runtimeNodeB {
				t.Fatalf("unconfirmed candidate reported as active: %v", status)
			}
			// Also exercise the earlier kernel fork/exec-to-PID write window.
			r := runtimeController{dir: dir}
			if err := r.load(); err != nil || r.state.Process == nil || r.state.Pending == nil {
				t.Fatalf("expected a genuine interrupted launch journal: %v", err)
			}
			s := r.state
			s.Process = &runtimeLaunch{Token: s.Process.Token}
			if err := r.save(s); err != nil {
				t.Fatal(err)
			}
			var checks int
			check := func(port int, _ string) error {
				checks++
				if marker, err := runtimeReadMarker(port); marker != "fake-a" || err != nil {
					return fmt.Errorf("recovery probed the wrong process: %q %v", marker, err)
				}
				return nil
			}
			err := runtimeDispatch(dir, []string{"start"}, runtimeAcceptConfig, check)
			status := runtimeStatus(t, dir)
			if haveConfirmed {
				if err != nil || checks != 1 || status["node"] != runtimeNodeA || status["state"] != "running" {
					t.Fatalf("confirmed runtime was not restored and checked: %v, checks=%d, %v", err, checks, status)
				}
			} else {
				if err == nil || checks != 0 || status["node"] != "" || status["state"] != "stopped" {
					t.Fatalf("first interrupted attempt was not discarded: %v, checks=%d, %v", err, checks, status)
				}
				if marker, err := runtimeReadMarker(port); err == nil {
					t.Fatalf("interrupted first launch left a live listener: %q", marker)
				}
			}
		})
	}
}

func TestRuntimeCrashWorker(t *testing.T) {
	dir := os.Getenv("ARGUS_RUNTIME_TEST_DIR")
	if dir == "" {
		return // This entry point is only driven by the parent test.
	}
	port, err := strconv.Atoi(os.Getenv("ARGUS_RUNTIME_TEST_PORT"))
	if err != nil {
		t.Fatal(err)
	}
	check := func(_ int, _ string) error {
		if err := atomicPrivateWrite(filepath.Join(dir, "ready-to-interrupt"), nil); err != nil {
			return err
		}
		time.Sleep(time.Minute)
		return errors.New("test worker should have been interrupted")
	}
	t.Fatal(runtimeDispatch(dir, runtimeApplyArgs(runtimeNodeB, port), runtimeAcceptConfig, check))
}
