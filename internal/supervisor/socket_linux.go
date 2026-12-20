package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxFrame       = 256
	dialTimeout    = time.Second
	commandTimeout = 10 * time.Second
)

type reply struct {
	PID    int    `json:"pid"`
	Digest string `json:"digest"`
	Error  string `json:"error,omitempty"`
}

type request struct {
	verb  string
	reply chan reply // nil indicates a disconnected peer
}

// Session is one serialized manager operation. Close it even after a failed
// command; a dropped unconfirmed session triggers rollback on the supervisor.
// A transport failure can leave the result of the last command unknown.
type Session struct {
	conn   *net.UnixConn
	reader *bufio.Reader
	mu     sync.Mutex
}

// Dial checks the private service socket and authenticates the server UID.
func Dial(root string) (*Session, error) {
	dir, err := runtimeDir(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	before, err := socketStat(dir)
	if err != nil {
		return nil, fmt.Errorf("inspect supervisor socket: %w", err)
	}
	if before.Mode != unix.S_IFSOCK|0600 {
		return nil, errors.New("supervisor socket is not owner-only mode 0600")
	}
	conn, err := dialSocket(dir)
	if err != nil {
		return nil, err
	}
	if err := sameUID(conn); err != nil {
		conn.Close()
		return nil, err
	}
	after, err := socketStat(dir)
	if err != nil || after.Mode != before.Mode || !sameInode(before, after) {
		conn.Close()
		return nil, errors.New("supervisor socket changed during dial")
	}
	return &Session{conn: conn, reader: bufio.NewReaderSize(conn, maxFrame)}, nil
}

// Do sends one of status, sync, stop, stage, launch, or confirm. A successful reply
// reports the resulting child identity (zero and empty when stopped).
func (s *Session) Do(verb string) (pid int, digest string, err error) {
	if !allowed(verb) {
		return 0, "", errors.New("unsupported supervisor command")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.conn.SetDeadline(time.Now().Add(commandTimeout)); err != nil {
		return 0, "", err
	}
	if _, err := s.conn.Write([]byte(verb + "\n")); err != nil {
		s.Close()
		return 0, "", err
	}
	line, err := s.reader.ReadSlice('\n')
	if err != nil {
		s.Close()
		return 0, "", err
	}
	var r reply
	if err := json.Unmarshal(line, &r); err != nil || !validIdentity(r.PID, r.Digest) {
		s.Close()
		return 0, "", errors.New("invalid supervisor response")
	}
	if r.Error != "" {
		return 0, "", errors.New(r.Error)
	}
	return r.PID, r.Digest, nil
}

// Close closes this operation's connection. It can interrupt an in-flight Do.
func (s *Session) Close() error { return s.conn.Close() }

func allowed(verb string) bool {
	switch verb {
	case "status", "sync", "stop", "stage", "launch", "confirm":
		return true
	default:
		return false
	}
}

func validIdentity(pid int, digest string) bool {
	if pid == 0 {
		return digest == ""
	}
	if pid < 0 || len(digest) != 64 {
		return false
	}
	for _, c := range digest {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func socketPath(dir *os.File) string { return fdPath(dir.Fd()) + "/" + socketName }

func socketStat(dir *os.File) (st unix.Stat_t, err error) {
	err = unix.Fstatat(int(dir.Fd()), socketName, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil && (st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1) {
		err = errors.New("unsafe supervisor socket inode")
	}
	return st, err
}

func sameInode(a, b unix.Stat_t) bool { return a.Dev == b.Dev && a.Ino == b.Ino }

func dialSocket(dir *os.File) (*net.UnixConn, error) {
	conn, err := net.DialTimeout("unix", socketPath(dir), dialTimeout)
	if err != nil {
		return nil, err
	}
	return conn.(*net.UnixConn), nil
}

func sameUID(conn *net.UnixConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		cred, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if peerErr != nil || cred.Uid != uint32(os.Geteuid()) {
		return errors.New("supervisor peer is not the service user")
	}
	return nil
}

// listenSocket and its cleanup run only while the runtime directory is locked.
func listenSocket(dir *os.File) (*net.UnixListener, func(), error) {
	if st, err := socketStat(dir); err == nil {
		conn, err := dialSocket(dir)
		if err == nil {
			conn.Close()
			return nil, nil, errors.New("supervisor socket already has a listener")
		}
		if !errors.Is(err, unix.ECONNREFUSED) {
			return nil, nil, fmt.Errorf("cannot establish that supervisor socket is stale: %w", err)
		}
		if err := unlinkSocket(dir, st); err != nil {
			return nil, nil, err
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return nil, nil, err
	}

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath(dir), Net: "unix"})
	if err != nil {
		return nil, nil, err
	}
	ln.SetUnlinkOnClose(false) // Only unlink our inode via the locked directory.
	st, err := socketStat(dir)
	if err != nil {
		ln.Close()
		return nil, nil, err
	}
	cleanup := func() {
		ln.Close()
		_ = unlinkSocket(dir, st)
	}
	if err := chmodSocket(dir, st); err != nil {
		cleanup()
		return nil, nil, err
	}
	return ln, cleanup, nil
}

func chmodSocket(dir *os.File, want unix.Stat_t) error {
	fd, err := unix.Openat(int(dir.Fd()), socketName, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if !sameInode(st, want) {
		return errors.New("supervisor socket changed during setup")
	}
	return unix.Chmod(fdPath(uintptr(fd)), 0600)
}

func unlinkSocket(dir *os.File, want unix.Stat_t) error {
	have, err := socketStat(dir)
	if err != nil {
		return err
	}
	if !sameInode(want, have) {
		return errors.New("supervisor socket changed before cleanup")
	}
	return unix.Unlinkat(int(dir.Fd()), socketName, 0)
}

// serveConnections services exactly one peer through disconnect and requests
// rollback before doing application work for another peer.
func serveConnections(ctx context.Context, ln *net.UnixListener, requests chan<- request, done chan<- error) {
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			done <- err
			return
		}
		if sameUID(conn) != nil {
			conn.Close()
			continue
		}
		servePeer(ctx, conn, requests)
		select {
		case requests <- request{}:
		case <-ctx.Done():
			// Close the listener to end Accept even if the actor has not yet.
			ln.Close()
		}
	}
}

func servePeer(ctx context.Context, conn *net.UnixConn, requests chan<- request) {
	stopClose := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopClose()
	defer conn.Close()
	reader := bufio.NewReaderSize(conn, maxFrame)
	encoder := json.NewEncoder(conn)
	for {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return
		}
		verb := string(line[:len(line)-1])
		r := reply{Error: "unsupported supervisor command"}
		if allowed(verb) {
			response := make(chan reply, 1)
			select {
			case requests <- request{verb, response}:
			case <-ctx.Done():
				return
			}
			select {
			case r = <-response:
			case <-ctx.Done():
				return
			}
		}
		_ = conn.SetWriteDeadline(time.Now().Add(dialTimeout))
		if err := encoder.Encode(r); err != nil {
			return
		}
	}
}

// CheckAbsent proves that no supervisor owns runtime after a failed dial.
// A later service start must read the already-replayed active snapshot.
func CheckAbsent(root string) error {
	dir, e := runtimeDir(root)
	if e != nil {
		return e
	}
	defer dir.Close()
	if e = unix.Flock(int(dir.Fd()), unix.LOCK_SH|unix.LOCK_NB); e != nil {
		return errors.New("supervisor lease unavailable")
	}
	return nil
}
