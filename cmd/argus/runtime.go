//go:build linux

package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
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

	"github.com/MakksSh/Argus/internal/subscription"
)

const (
	runtimeListen         = "127.0.0.1"
	runtimeReadyTimeout   = 3 * time.Second
	runtimeStopTimeout    = 2 * time.Second
	runtimePollInterval   = 30 * time.Millisecond
	runtimeStateName      = "runtime.json"
	runtimeValidationName = "runtime-candidate.json"
)

// One atomic manifest commits both snapshots, the launch identity and the
// recovery intent. Config holds the exact bytes that passed validation and both
// traffic checks; the catalog is not needed to start or roll back a snapshot.
type runtimeRevision struct {
	Node   string `json:"node"`
	Port   int    `json:"port"`
	Relay  string `json:"relay"`
	Config []byte `json:"config"`
}

type runtimeLaunch struct {
	Token string `json:"token"`
	PID   int    `json:"pid"` // Zero: the process may exist but its PID was not published.
}

type runtimePending struct {
	Restore bool `json:"restore"` // The confirmed snapshot had been running.
}

type runtimeState struct {
	Current  *runtimeRevision `json:"current,omitempty"`
	Previous *runtimeRevision `json:"previous,omitempty"`
	Process  *runtimeLaunch   `json:"process,omitempty"`
	Pending  *runtimePending  `json:"pending,omitempty"`
}

type runtimeController struct {
	dir      string
	state    runtimeState
	validate func(string, string) error
	check    func(int, string) error
}

// The caller must hold the exclusive workdir lock for the entire command.
func runtimeCommand(workdir string, args []string) error {
	return runtimeDispatch(workdir, args, validateXray, checkTraffic)
}

func runtimeDispatch(workdir string, args []string, validate func(string, string) error, check func(int, string) error) error {
	if len(args) == 0 {
		return errors.New("usage: argus apply|start|stop|restart|rollback|status|test")
	}
	var candidate *runtimeRevision
	switch args[0] {
	case "apply":
		var err error
		candidate, err = runtimeCandidate(workdir, args[1:])
		if err != nil {
			return err
		}
	case "start", "stop", "restart", "rollback", "status", "test":
		if len(args) != 1 {
			return fmt.Errorf("usage: argus %s", args[0])
		}
	default:
		return errors.New("usage: argus apply|start|stop|restart|rollback|status|test")
	}

	dir, err := filepath.Abs(workdir)
	if err == nil {
		dir, err = filepath.EvalSymlinks(dir)
	}
	if err != nil {
		return errors.New("runtime work directory is unavailable")
	}
	r := runtimeController{dir: dir, validate: validate, check: check}
	if err := r.load(); err != nil {
		return err
	}
	if args[0] == "status" {
		return r.status()
	}
	if args[0] == "stop" {
		return r.stop()
	}
	if r.state.Pending != nil {
		if err := r.recover(); err != nil {
			return fmt.Errorf("recover interrupted runtime change: %w", err)
		}
	}

	live, err := r.livePID()
	if err != nil {
		return err
	}
	current := r.state.Current
	switch args[0] {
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
		if args[0] == "start" && live != 0 {
			return nil
		}
		candidate = current
	case "rollback":
		candidate = r.state.Previous
		if candidate == nil {
			return errors.New("no previous confirmed Xray configuration")
		}
	case "apply":
		if current != nil && bytes.Equal(candidate.Config, current.Config) {
			if live != 0 {
				return nil
			}
			candidate = current
		}
	}
	return r.change(candidate, live != 0)
}

func runtimeCandidate(workdir string, args []string) (*runtimeRevision, error) {
	flags := flag.NewFlagSet("apply", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // flag errors may repeat secret input.
	nodeID := flags.String("node", "", "")
	portText := flags.String("port", "2081", "")
	listen := flags.String("listen", runtimeListen, "")
	udp := flags.String("udp-address", runtimeListen, "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return nil, errors.New("usage: argus apply --node FULLID [--port PORT] [--listen 127.0.0.1] [--udp-address IP]")
	}
	if !runtimeHex(*nodeID, 24) {
		return nil, errors.New("apply requires a full node ID")
	}
	relay, err := netip.ParseAddr(*udp)
	if err != nil || !runtimeUsableRelay(relay) || *listen != runtimeBind(*udp) {
		return nil, errors.New("use 127.0.0.1 with loopback relay or matching private IPv4 --listen and --udp-address")
	}
	port, err := subscription.ParsePort(*portText)
	if err != nil {
		return nil, err
	}
	items, err := readCatalog(workdir)
	if err != nil {
		return nil, err
	}
	for _, node := range items.Nodes {
		if node.ID != *nodeID {
			continue
		}
		cfg, err := subscription.GenerateConfig(node, *listen, port, relay.String())
		if err != nil {
			return nil, errors.New("could not generate runtime configuration")
		}
		encoded, err := cfg.JSON()
		if err != nil {
			return nil, errors.New("could not encode runtime configuration")
		}
		return &runtimeRevision{Node: node.ID, Port: port, Relay: relay.String(), Config: encoded}, nil
	}
	return nil, errors.New("requested node ID does not exist")
}

func runtimeHex(s string, size int) bool {
	if len(s) != size {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (r *runtimeController) load() error {
	data, err := os.ReadFile(filepath.Join(r.dir, runtimeStateName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("could not read runtime state")
	}
	var s runtimeState
	if json.Unmarshal(data, &s) != nil || !runtimeValidRevision(s.Current) || !runtimeValidRevision(s.Previous) ||
		(s.Current == nil && (s.Previous != nil || s.Pending == nil && s.Process != nil || s.Pending != nil && s.Pending.Restore)) ||
		(s.Process != nil && (!runtimeHex(s.Process.Token, 32) || s.Process.PID < 0 || s.Process.PID == 1 || s.Process.PID == 0 && s.Pending == nil)) {
		return errors.New("runtime state is corrupt; no process was changed")
	}
	r.state = s
	return nil
}

func runtimeValidRevision(rev *runtimeRevision) bool {
	if rev == nil {
		return true
	}
	if !runtimeHex(rev.Node, 24) || rev.Port < 1 || rev.Port > 65535 {
		return false
	}
	if ip, err := netip.ParseAddr(rev.Relay); err != nil || !runtimeUsableRelay(ip) {
		return false
	}
	var cfg subscription.Config
	if json.Unmarshal(rev.Config, &cfg) != nil || len(cfg.Inbounds) != 1 || len(cfg.Outbounds) != 1 {
		return false
	}
	in := cfg.Inbounds[0]
	return in.Listen == runtimeBind(rev.Relay) && in.Protocol == "socks" && in.Settings.UDP && in.Port == rev.Port && in.Settings.IP == rev.Relay
}

func runtimeUsableRelay(ip netip.Addr) bool {
	return ip.Is4() && (ip.IsLoopback() || ip.IsPrivate())
}

// LAN requires identical explicit addresses; loopback supports an independent relay.
func runtimeBind(relay string) string {
	if ip, e := netip.ParseAddr(relay); e == nil && ip.Is4() && ip.IsPrivate() {
		return relay
	}
	return runtimeListen
}

func (r *runtimeController) save(s runtimeState) error {
	data, err := json.Marshal(s)
	if err != nil {
		return errors.New("could not encode runtime state")
	}
	if err := atomicPrivateWrite(filepath.Join(r.dir, runtimeStateName), data); err != nil {
		return errors.New("could not publish runtime state")
	}
	// Rename already committed in this filesystem view. If the directory fsync
	// fails, report uncertain durability rather than undoing a published commit.
	r.state = s
	dir, err := os.Open(r.dir)
	if err != nil {
		return errors.New("runtime state was published but its durability is uncertain")
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return errors.New("runtime state was published but its durability is uncertain")
	}
	return nil
}

func (r *runtimeController) status() error {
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
	_, err := fmt.Printf("state=%s\npid=%d\nnode=%s\nport=%d\n", state, pid, node, port)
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

func runtimeBinary() (string, error) {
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
	if err := atomicPrivateWrite(path, rev.Config); err != nil {
		return errors.New("could not stage private Xray configuration")
	}
	defer os.Remove(path)
	if err := r.validate(binary, path); err != nil {
		return errors.New("Xray configuration validation failed")
	}
	return nil
}

func (r *runtimeController) change(rev *runtimeRevision, wasRunning bool) error {
	binary, err := runtimeBinary()
	if err != nil {
		return err
	}
	if err := r.validateRevision(binary, rev); err != nil {
		return err
	}
	if !wasRunning || rev.Port != r.state.Current.Port || runtimeBind(rev.Relay) != runtimeBind(r.state.Current.Relay) {
		if err := runtimeCheckPort(rev.Port, runtimeBind(rev.Relay)); err != nil {
			return err
		}
	}
	s := r.state
	s.Pending = &runtimePending{Restore: wasRunning}
	if err := r.save(s); err != nil {
		return err
	}
	if err := r.discard(); err != nil {
		return err // Leave the journal for a later recovery or stop.
	}
	if err := r.launch(binary, rev); err != nil {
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
	if err := r.save(s); err != nil {
		if r.state.Pending != nil { // The new snapshot was not published.
			if recoveryErr := r.recover(); recoveryErr != nil {
				return fmt.Errorf("%w; recovery failed: %w", err, recoveryErr)
			}
		}
		return err
	}
	return nil
}

func (r *runtimeController) recover() error {
	if err := r.discard(); err != nil {
		return err
	}
	var restoreErr error
	if r.state.Pending.Restore {
		rev := r.state.Current
		binary, err := runtimeBinary()
		if err == nil {
			err = r.validateRevision(binary, rev)
		}
		if err == nil {
			err = r.launch(binary, rev)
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
	return errors.Join(restoreErr, r.save(s))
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
	if err := runtimeCheckPort(rev.Port, runtimeBind(rev.Relay)); err != nil {
		return err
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
	if err := atomicPrivateWrite(path, rev.Config); err != nil {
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
	s.Process = &runtimeLaunch{Token: proc.Token, PID: cmd.Process.Pid}
	if err := r.save(s); err != nil {
		return err
	}
	if err := r.waitReady(s.Process.PID, rev.Port, runtimeBind(rev.Relay)); err != nil {
		return err
	}
	return r.checkRunning(s.Process.PID, rev)
}

func (r *runtimeController) checkRunning(pid int, rev *runtimeRevision) error {
	if err := r.check(rev.Port, rev.Relay); err != nil {
		var failure *probeFailure
		if errors.As(err, &failure) {
			return fmt.Errorf("%s check failed; verify upstream and check target", failure.stage)
		}
		return errors.New("candidate Xray traffic check failed")
	}
	live, err := r.livePID()
	if err != nil || live != pid || !runtimeOwnsListener(pid, rev.Port, runtimeBind(rev.Relay)) {
		return errors.New("Xray stopped serving during the traffic check")
	}
	return nil
}

func (r *runtimeController) configPath(p *runtimeLaunch) string {
	return filepath.Join(r.dir, "runtime-launch-"+p.Token+".json")
}

func (r *runtimeController) livePID() (int, error) {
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
