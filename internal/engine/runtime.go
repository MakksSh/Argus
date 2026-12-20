//go:build linux

package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/MakksSh/Argus/internal/core"
	"github.com/MakksSh/Argus/internal/storage"
	"github.com/MakksSh/Argus/internal/supervisor"
)

const (
	runtimeReadyTimeout = 3 * time.Second
	runtimeStopTimeout  = 2 * time.Second
	runtimePollInterval = 30 * time.Millisecond

	runtimeValidationName = "runtime-candidate.json"
)

type runtimeRevision = core.Revision
type runtimeLaunch = core.Launch
type runtimeState = core.State
type runtimePending = core.Pending

type runtimeController struct {
	session   *supervisor.Session
	repo      *core.Repository
	candidate []byte
	uncertain bool
	dir       string
	state     runtimeState
	validate  func(string, string) error
	check     func(int, string) error
}

func execute(workdir, action string, options []string, validate func(string, string) error, check func(int, string) error, out io.Writer) error {
	dir, err := filepath.Abs(workdir)

	if err != nil {
		return errors.New("runtime work directory is unavailable")
	}
	r := runtimeController{dir: dir, validate: validate, check: check}
	if err := r.load(); err != nil {
		return err
	}
	managed, err := Managed(dir)
	if err != nil {
		return err
	}
	if managed {
		if r.state.Process != nil {
			return errors.New("standalone process lease in supervised workspace")
		}
		r.session, err = supervisor.Dial(dir)
		if err != nil {
			return errors.New("argus-xray unavailable; standalone fallback disabled")
		}
		defer func() {
			if r.session != nil {
				r.session.Close()
			}
		}()
		if err = r.reconcile(action); err != nil {
			return err
		}
	}
	if action == "status" {
		return r.status(out)
	}
	if action == "stop" {
		return r.stop()
	}
	if r.state.Pending != nil {
		if err := r.recover(); err != nil {
			return fmt.Errorf("recover interrupted runtime change: %w", err)
		}
		// Confirmation closes the recovery transaction; a new action needs
		// its own disconnect/rollback boundary.
		if r.session != nil {
			r.session.Close()
			r.session, err = supervisor.Dial(dir)
			if err != nil {
				return err
			}
			if err = r.reconcile(action); err != nil {
				return err
			}
		}
	}

	var candidate *core.Revision
	live, err := r.livePID()
	if err != nil {
		return err
	}
	current := r.state.Current
	switch action {
	case "test":
		if live == 0 || current == nil {
			return errors.New("confirmed Xray is not running")
		}
		if err := r.waitReady(live, current.Port, runtimeBind(current.Relay)); err != nil {
			return err
		}
		return r.checkRunning(live, current)
	case "start", "restart":
		if current == nil {
			return errors.New("no confirmed Xray configuration; apply a node first")
		}
		if action == "start" && live != 0 {
			return nil
		}
		candidate = current
	case "rollback":
		candidate = r.state.Previous
		if candidate == nil {
			return errors.New("no previous confirmed Xray configuration")
		}
	case "apply":
		candidate, err = runtimeCandidate(workdir, options)
		if err != nil {
			return err
		}
		if current != nil && bytes.Equal(candidate.Config, current.Config) {
			if live != 0 {
				return nil
			}
			candidate = current
		}
	}
	return r.change(candidate, live != 0)
}

func (r *runtimeController) load() error {
	repo, e := core.Open(r.dir)
	if e != nil {
		return e
	}
	r.repo = repo
	r.state, e = repo.State()
	return e
}

func runtimeValidRevision(rev *runtimeRevision) bool { return core.ValidRevision(rev) }

func runtimeBind(relay string) string { return core.Bind(relay) }

func (r *runtimeController) save(s runtimeState) error {
	if r.repo == nil {
		repo, e := core.Open(r.dir)
		if e != nil {
			return e
		}
		r.repo = repo
	}
	next, e := r.repo.Save(s, r.candidate)
	if e != nil {
		r.uncertain = true
		return fmt.Errorf("runtime publication failed; reopen before recovery: %w", e)
	}
	r.state = next
	return nil
}

func (r *runtimeController) status(out io.Writer) error {
	s := r.state
	state, pid, node, port := "stopped", 0, "", 0
	if s.Current != nil {
		node, port = s.Current.Node, s.Current.Port
	}
	if s.Pending != nil {
		state = "recovery-required"
	} else {
		var err error
		pid, err = r.livePID()
		if err != nil {
			return err
		}
		if pid != 0 {
			state = "running"
		}
	}
	_, err := fmt.Fprintf(out, "state=%s\npid=%d\nnode=%s\nport=%d\n", state, pid, node, port)
	return err
}

func (r *runtimeController) stop() error {
	if r.state.Pending != nil && r.state.Pending.Restore {
		// Persist the explicit stop before signaling. Another interruption after
		// this point must not cause normal recovery to revive the old process.
		s := r.state
		s.Pending = &runtimePending{}
		if err := r.save(s); err != nil {
			return err
		}
	}
	if r.session != nil {
		_, _, e := r.session.Do("stop")
		if e != nil {
			return e
		}
		if r.state.Pending != nil {
			s := r.state
			s.Pending = nil
			return r.save(s)
		}
		return nil
	}
	if err := r.discard(); err != nil {
		return err
	}
	if r.state.Pending == nil {
		return nil
	}
	s := r.state
	s.Pending = nil
	return r.save(s)
}

func Binary() (string, error) {
	binary := os.Getenv("ARGUS_XRAY")
	if binary == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", errors.New("could not locate sibling Xray executable")
		}
		binary = filepath.Join(filepath.Dir(exe), "xray")
	}
	path, err := filepath.Abs(binary)
	if err != nil {
		return "", errors.New("could not resolve Xray executable")
	}
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return "", errors.New("Xray executable is unavailable")
	}
	return path, nil
}

func (r *runtimeController) validateRevision(binary string, rev *runtimeRevision) error {
	path := filepath.Join(r.dir, runtimeValidationName)
	if err := storage.WritePrivate(path, rev.Config); err != nil {
		return errors.New("could not stage private Xray configuration")
	}
	defer os.Remove(path)
	if err := r.validate(binary, path); err != nil {
		return errors.New("Xray configuration validation failed")
	}
	return nil
}

func (r *runtimeController) change(rev *runtimeRevision, wasRunning bool) error {
	binary, err := Binary()
	if err != nil {
		return err
	}
	if err := r.validateRevision(binary, rev); err != nil {
		return err
	}
	for _, c := range rev.Routes() {
		held := false
		if wasRunning {
			for _, live := range r.state.Current.Routes() {
				if c.Port == live.Port && c.Listen == live.Listen {
					held = true
					break
				}
			}
		}
		if !held {
			if e := runtimeCheckPort(c.Port, c.Listen); e != nil {
				return e
			}
		}
	}
	r.candidate = rev.Config
	s := r.state
	s.Pending = &runtimePending{Restore: wasRunning}
	if err := r.save(s); err != nil {
		return err
	}
	if err := r.discard(); err != nil {
		return err // Leave the journal for a later recovery or stop.
	}
	if err := r.launch(binary, rev); err != nil {
		if r.uncertain {
			return err
		}
		if recoveryErr := r.recover(); recoveryErr != nil {
			return fmt.Errorf("%w; recovery failed: %w", err, recoveryErr)
		}
		if wasRunning {
			return fmt.Errorf("%w; previous configuration restored and checked", err)
		}
		return err
	}
	s = r.state
	if s.Current != rev {
		s.Previous, s.Current = s.Current, rev
	}
	s.Pending = nil
	s.LastChange = "confirmed"
	return r.finish(s, true)
}

func (r *runtimeController) recover() error {
	if err := r.discard(); err != nil {
		return err
	}
	var restoreErr error
	if r.state.Pending.Restore {
		rev := r.state.Current
		binary, err := Binary()
		if err == nil {
			err = r.validateRevision(binary, rev)
		}
		if err == nil {
			r.candidate = rev.Config
			err = r.launch(binary, rev)
			if r.uncertain {
				return err
			}
		}
		if err != nil {
			restoreErr = fmt.Errorf("confirmed Xray could not be restored: %w", err)
			if cleanupErr := r.discard(); cleanupErr != nil {
				return errors.Join(restoreErr, cleanupErr)
			}
		}
	}
	s := r.state
	s.Pending = nil
	s.LastChange = "rejected"
	if restoreErr != nil {
		s.LastChange = "restore_failed"
	}
	return errors.Join(restoreErr, r.finish(s, restoreErr == nil && r.state.Pending.Restore))
}

func runtimeCheckPort(port int, bind string) error {
	listener, err := net.Listen("tcp4", net.JoinHostPort(bind, strconv.Itoa(port)))
	if err != nil {
		return errors.New("SOCKS TCP port is unavailable")
	}
	_ = listener.Close()
	return nil
}

func (r *runtimeController) launch(binary string, rev *runtimeRevision) error {
	for _, c := range rev.Routes() {
		if e := runtimeCheckPort(c.Port, c.Listen); e != nil {
			return e
		}
	}
	if r.session != nil {
		return r.launchManaged(binary, rev)
	}
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		return errors.New("could not verify Linux pidfd support")
	}
	handleErr := self.WithHandle(func(uintptr) {})
	_ = self.Release()
	if handleErr != nil {
		return errors.New("runtime requires Linux pidfd support")
	}

	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return errors.New("could not allocate Xray launch identity")
	}
	proc := runtimeLaunch{Token: hex.EncodeToString(token[:])}
	s := r.state
	s.Process = &proc
	if err := r.save(s); err != nil {
		return err
	}
	path := r.configPath(&proc)
	if err := storage.WritePrivate(path, rev.Config); err != nil {
		return errors.New("could not install private Xray launch configuration")
	}
	cmd := exec.Command(binary, "run", "-config", path)
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	// No Xray stdout/stderr reaches the terminal or persistent logs. Passing the
	// file as fd 3 transfers its flock across fork/exec. Recovery can distinguish
	// "never launched" from "launch in progress" before a PID is published.
	lease, err := os.Open(path)
	if err != nil {
		return errors.New("could not open private Xray launch lease")
	}
	defer lease.Close()
	if err := syscall.Flock(int(lease.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("could not acquire private Xray launch lease")
	}
	cmd.ExtraFiles = []*os.File{lease}
	if err := cmd.Start(); err != nil {
		return errors.New("could not start Xray")
	}
	_ = lease.Close() // The running child holds the lease independently of this CLI.
	go func() { _ = cmd.Wait() }()
	s = r.state
	s.Process = &runtimeLaunch{Token: proc.Token, PID: cmd.Process.Pid}
	if err := r.save(s); err != nil {
		return err
	}
	for _, c := range rev.Routes() {
		if e := r.waitReady(s.Process.PID, c.Port, c.Listen); e != nil {
			return e
		}
	}
	return r.checkRunning(s.Process.PID, rev)
}

func (r *runtimeController) checkRunning(pid int, rev *runtimeRevision) error {
	for _, c := range rev.Routes() {
		if !runtimeOwnsListener(pid, c.Port, c.Listen) {
			return errors.New("Xray does not own the expected listener")
		}
		if err := r.check(c.Port, c.Relay); err != nil {
			var failure *probeFailure
			if errors.As(err, &failure) {
				return fmt.Errorf("%s check failed; verify upstream and check target", failure.stage)
			}
			return errors.New("candidate Xray traffic check failed")
		}
		live, err := r.livePID()
		if err != nil || live != pid || !runtimeOwnsListener(pid, c.Port, c.Listen) {
			return errors.New("Xray stopped serving during the traffic check")
		}
	}
	return nil
}

func (r *runtimeController) configPath(p *runtimeLaunch) string {
	return filepath.Join(r.dir, "runtime-launch-"+p.Token+".json")
}

func (r *runtimeController) livePID() (int, error) {
	if r.session != nil {
		pid, _, e := r.session.Do("status")
		return pid, e
	}
	p, err := r.ownedProcess()
	if err != nil || p == nil {
		return 0, err
	}
	defer p.Release()
	exited, err := runtimeWaitExit(p, 0)
	if err != nil || exited {
		return 0, err
	}
	return p.Pid, nil
}

func (r *runtimeController) discard() error {
	if r.session != nil {
		_, _, e := r.session.Do("stage")
		return e
	}
	if r.state.Process == nil {
		return nil
	}
	p, err := r.ownedProcess()
	if err != nil {
		return err
	}
	if p != nil {
		defer p.Release()
		if err := runtimeTerminate(p); err != nil {
			return err
		}
	}
	if err := os.Remove(r.configPath(r.state.Process)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("could not remove private Xray launch configuration")
	}
	s := r.state
	s.Process = nil
	return r.save(s)
}

func runtimeTerminate(p *os.Process) error {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		if err := p.Signal(sig); errors.Is(err, os.ErrProcessDone) {
			return nil
		} else if err != nil {
			return errors.New("could not stop owned Xray process")
		}
		exited, err := runtimeWaitExit(p, runtimeStopTimeout)
		if err != nil {
			return err
		}
		if exited {
			return nil
		}
	}
	return errors.New("owned Xray process did not stop in time")
}

func runtimeWaitExit(p *os.Process, timeout time.Duration) (bool, error) {
	poll, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		return false, errors.New("could not watch Xray process exit")
	}
	defer syscall.Close(poll)
	var registerErr error
	err = p.WithHandle(func(handle uintptr) {
		fd := int(handle)
		registerErr = syscall.EpollCtl(poll, syscall.EPOLL_CTL_ADD, fd, &syscall.EpollEvent{Events: syscall.EPOLLIN, Fd: int32(fd)})
	}) // The process remains acquired until our caller releases it.
	if errors.Is(err, os.ErrProcessDone) {
		return true, nil
	}
	if err != nil || registerErr != nil {
		return false, errors.New("could not watch Xray process exit")
	}
	var events [1]syscall.EpollEvent
	deadline := time.Now().Add(timeout)
	for {
		wait := max(0, time.Until(deadline).Milliseconds())
		n, err := syscall.EpollWait(poll, events[:], int(wait))
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return false, errors.New("could not watch Xray process exit")
		}
		return n > 0, nil
	}
}

func (r *runtimeController) ownedProcess() (*os.Process, error) {
	p := r.state.Process
	if p == nil {
		return nil, nil
	}
	path := r.configPath(p)
	if p.PID != 0 {
		return runtimeOpenOwned(p.PID, path)
	}
	lease, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil // Launch never reached fork, or cleanup already removed the file.
	}
	if err != nil {
		return nil, errors.New("could not read pending Xray launch lease")
	}
	defer lease.Close()
	deadline := time.Now().Add(runtimeReadyTimeout)
	for {
		err := syscall.Flock(int(lease.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil, nil // No child owns this launch; closing releases our probe lock.
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("could not inspect pending Xray launch lease")
		}
		proc, err := runtimeFindLaunch(path)
		if err != nil || proc != nil {
			return proc, err
		}
		if time.Now().After(deadline) {
			return nil, errors.New("pending Xray launch could not be identified")
		}
		time.Sleep(runtimePollInterval)
	}
}

func runtimeFindLaunch(path string) (*os.Process, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, errors.New("could not inspect pending Xray process")
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 || !runtimeMatches(pid, path) {
			continue
		}
		proc, err := runtimeOpenOwned(pid, path)
		if err != nil || proc != nil {
			return proc, err
		}
	}
	return nil, nil
}

func runtimeMatches(pid int, path string) bool {
	cmdline, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return false
	}
	// Match only the Xray invocation and this private, unpredictable path. The
	// possible interpreter prefix also allows a trusted executable wrapper that execs Xray.
	return bytes.HasSuffix(cmdline, []byte("\x00run\x00-config\x00"+path+"\x00"))
}

func runtimeOpenOwned(pid int, path string) (*os.Process, error) {
	// Acquire the kernel's process identity *before* validating /proc. If the
	// PID is reused during inspection, later signals still target only this fd.
	proc, err := os.FindProcess(pid)
	if err != nil {
		return nil, errors.New("could not inspect Xray process")
	}
	if !runtimeMatches(pid, path) {
		_ = proc.Release()
		return nil, nil
	}
	ownsLease, err := runtimeHoldsLease(pid, path)
	if err != nil || !ownsLease {
		_ = proc.Release()
		return nil, err
	}
	err = proc.WithHandle(func(uintptr) {})
	if err == nil {
		return proc, nil
	}
	_ = proc.Release()
	if errors.Is(err, os.ErrProcessDone) {
		return nil, nil
	}
	return nil, errors.New("runtime requires a Linux pidfd to control Xray")
}

func runtimeHoldsLease(pid int, path string) (bool, error) {
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	target, err := os.Readlink(filepath.Join(dir, "fd", "3"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errors.New("could not inspect Xray launch file descriptor")
	}
	if target != path && target != path+" (deleted)" {
		return false, nil
	}
	info, err := os.ReadFile(filepath.Join(dir, "fdinfo", "3"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errors.New("could not inspect Xray launch file lock")
	}
	for _, line := range strings.Split(string(info), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 && fields[0] == "lock:" && fields[2] == "FLOCK" && fields[4] == "WRITE" {
			return true, nil
		}
	}
	return false, nil
}

func (r *runtimeController) waitReady(pid, port int, bind string) error {
	deadline := time.Now().Add(runtimeReadyTimeout)
	for {
		live, err := r.livePID()
		if err != nil {
			return err
		}
		if live != pid {
			return errors.New("Xray exited before SOCKS readiness")
		}
		if runtimeOwnsListener(pid, port, bind) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("Xray SOCKS readiness timed out")
		}
		time.Sleep(runtimePollInterval)
	}
}

// Confirm the listener is held by Xray, not just reachable at the same port.
func runtimeOwnsListener(pid, port int, bind string) bool {
	procDir := filepath.Join("/proc", strconv.Itoa(pid))
	fds, err := os.ReadDir(filepath.Join(procDir, "fd"))
	if err != nil {
		return false
	}
	sockets := make(map[string]bool)
	for _, fd := range fds {
		link, err := os.Readlink(filepath.Join(procDir, "fd", fd.Name()))
		if err == nil && strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
			sockets[link[len("socket:["):len(link)-1]] = true
		}
	}
	if len(sockets) == 0 {
		return false
	}
	// The IPv4 fields are printed in native byte order by Linux procfs.
	ip := netip.MustParseAddr(bind).As4()
	return runtimeListenerIn(filepath.Join(procDir, "net", "tcp"), fmt.Sprintf("%08X:%04X", binary.NativeEndian.Uint32(ip[:]), port), sockets)
}

func runtimeListenerIn(path, address string, sockets map[string]bool) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		if len(fields) >= 10 && fields[1] == address && fields[3] == "0A" && sockets[fields[9]] {
			return true
		}
	}
	return false
}

func Validate(binary, path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "run", "-test", "-config", path)
	cmd.Env = []string{}
	if err := cmd.Run(); err != nil {
		return errors.New("Xray validation failed or timed out")
	}
	return nil
}
