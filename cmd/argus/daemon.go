package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/MakksSh/Argus/internal/core"
	"github.com/MakksSh/Argus/internal/engine"
	"github.com/MakksSh/Argus/internal/storage"
	"github.com/MakksSh/Argus/internal/supervisor"
	"golang.org/x/sys/unix"
)

const maxRequest = 6 << 20
const maxResponse = 32 << 20
const socketName = "argus.sock"

type request struct {
	Args []string `json:"args"`
	Data []byte   `json:"data,omitempty"`
	URL  string   `json:"url,omitempty"`
}
type reply struct {
	Output     string `json:"output"`
	Diagnostic string `json:"diagnostic"`
	Error      string `json:"error"`
}

func route(root string, args []string) error {
	offline := args[0] == "--offline"
	if offline {
		args = args[1:]
		if len(args) == 0 {
			return errors.New("missing offline command")
		}
	}
	if args[0] == "xray-service" {
		if len(args) != 1 || offline {
			return errors.New("usage: argus xray-service")
		}
		if ok, e := engine.Managed(root); e != nil || !ok {
			return errors.New("run service-init first")
		}
		binary, e := engine.Binary()
		if e != nil {
			return e
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return supervisor.Serve(ctx, root, binary)
	}
	service := args[0] == "web-proxy" || args[0] == "web-listen" || args[0] == "web-password" || args[0] == "daemon" || args[0] == "service-init"
	if !offline && !service {
		if _, e := os.Lstat(filepath.Join(root, socketName)); e == nil {
			req, e := prepare(args)
			if e != nil {
				return e
			}
			return call(root, req)
		} else if !errors.Is(e, os.ErrNotExist) {
			return errors.New("cannot inspect manager socket")
		}
	}
	dir, e := storage.LockRoot(root)
	if e != nil {
		return e
	}
	defer dir.Close()
	switch args[0] {
	case "web-proxy":
		var origin string
		var peers []string
		switch {
		case len(args) == 2 && args[1] == "off":
		case len(args) >= 3:
			origin, peers = args[1], args[2:]
		default:
			return errors.New("usage: argus web-proxy https://domain[:port] IP [IP ...] | off")
		}
		repo, err := core.Open(root)
		if err != nil {
			return err
		}
		return repo.SetWebProxy(origin, peers)
	case "web-listen":
		if len(args) != 2 {
			return errors.New("usage: argus web-listen IP:PORT")
		}
		if _, err := core.WebAddress(args[1]); err != nil {
			return err
		}
		repo, err := core.Open(root)
		if err != nil {
			return err
		}
		return repo.SetWebListen(args[1])
	case "web-password":
		if len(args) != 1 {
			return errors.New("usage: argus web-password < private-file")
		}
		return webPassword(root)
	case "service-init":
		if len(args) != 1 || offline {
			return errors.New("usage: argus service-init")
		}
		return engine.Enable(root)
	case "daemon":
		if offline || len(args) > 2 || len(args) == 2 && args[1] != "--supervised" {
			return errors.New("usage: argus daemon [--supervised]")
		}
		if len(args) == 2 {
			if ok, e := engine.Managed(root); e != nil || !ok {
				return errors.New("run service-init first")
			}
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return serve(ctx, root)
	case "config":
		if len(args) >= 2 {
			switch args[1] {
			case "generate":
				return generateConfig(root, args[2:])
			case "validate":
				return validateConfig(args[2:])
			}
		}
		return errors.New("usage: argus config generate|validate")
	}
	if !offline {
		if managed, e := engine.Managed(root); e != nil || managed {
			return errors.New("manager unavailable; use --offline deliberately as service user")
		}
	}
	req, e := prepare(args)
	if e != nil {
		return e
	}
	return dispatch(root, req, os.Stdout, os.Stderr)
}

func peer(c *net.UnixConn) (uint32, error) {
	raw, e := c.SyscallConn()
	if e != nil {
		return 0, e
	}
	var cred *unix.Ucred
	var err error
	e = raw.Control(func(fd uintptr) { cred, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if e != nil || err != nil || cred == nil {
		return 0, errors.New("unverified Unix peer")
	}
	return cred.Uid, nil
}

func socketOwner(path string) (uint32, error) {
	st, e := os.Lstat(path)
	if e != nil {
		return 0, e
	}
	if st.Mode() != os.ModeSocket|0600 {
		return 0, errors.New("expected private manager socket")
	}
	return st.Sys().(*syscall.Stat_t).Uid, nil
}

func call(root string, req request) error {
	// Pin the caller-selected root without following aliases. A root client
	// may connect to an explicitly chosen service account, not write its state.
	for part := range strings.SplitSeq(root, "/") {
		if part == ".." {
			return errors.New("parent traversal in manager root")
		}
	}
	fd, e := unix.Openat2(unix.AT_FDCWD, root, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if e != nil {
		return errors.New("cannot pin manager root without symlinks")
	}
	defer unix.Close(fd)
	pinned := fmt.Sprintf("/proc/self/fd/%d", fd)
	path := filepath.Join(pinned, socketName)
	owner, e := socketOwner(path)
	if e != nil {
		return e
	}
	parent, e := os.Stat(pinned)
	if e != nil || parent.Mode() != os.ModeDir|0700 || parent.Sys().(*syscall.Stat_t).Uid != owner || os.Geteuid() != 0 && owner != uint32(os.Geteuid()) {
		return errors.New("untrusted manager socket")
	}
	conn, e := net.DialTimeout("unix", path, 2*time.Second)
	if e != nil {
		return errors.New("manager unreachable; no local retry")
	}
	defer conn.Close()
	uid, e := peer(conn.(*net.UnixConn))
	if e != nil || uid != owner {
		return errors.New("manager identity mismatch")
	}
	if e = conn.SetDeadline(time.Now().Add(5 * time.Minute)); e != nil {
		return e
	}
	unknown := errors.New("manager reply unavailable; check status before retrying")
	if json.NewEncoder(conn).Encode(req) != nil {
		return unknown
	}
	var res reply
	if json.NewDecoder(io.LimitReader(conn, maxResponse)).Decode(&res) != nil {
		return unknown
	}
	fmt.Fprint(os.Stdout, res.Output)
	fmt.Fprint(os.Stderr, res.Diagnostic)
	if res.Error != "" {
		return errors.New(res.Error)
	}
	return nil
}

// Caller owns the root flock for the full lifetime. Exactly one request is
// admitted at a time; shutdown drains the accepted operation, never replays it.
func serve(ctx context.Context, root string) error {
	if _, e := core.Open(root); e != nil {
		return e
	}
	if e := engine.ReconcileBoot(root); e != nil {
		return e
	}
	path := filepath.Join(root, socketName)
	if uid, e := socketOwner(path); e == nil && uid == uint32(os.Geteuid()) {
		if e = os.Remove(path); e != nil {
			return e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return errors.New("unsafe manager socket path")
	}
	ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		return e
	}
	defer ln.Close()
	if e = os.Chmod(path, 0600); e != nil {
		return e
	}
	panel := &panel{root: root, fetch: fetchSubscription}
	closeWeb, e := panel.start(func() { ln.Close() })
	if e != nil {
		return e
	}
	defer closeWeb()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		c, e := ln.AcceptUnix()
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return e
		}
		handle(c, panel)
	}
}

func handle(c *net.UnixConn, p *panel) {
	defer c.Close()
	uid, e := peer(c)
	if e != nil || uid != 0 && uid != uint32(os.Geteuid()) {
		return
	}
	if c.SetReadDeadline(time.Now().Add(4*time.Second)) != nil {
		return
	}
	line, e := bufio.NewReader(io.LimitReader(c, maxRequest)).ReadBytes('\n')
	if e != nil {
		return
	}
	var req request
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	var res reply
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || len(req.Args) == 0 || len(req.Args) > 24 || req.Args[0] == "config" {
		res.Error = "invalid manager request"
	} else {
		var out, diag bytes.Buffer
		p.writer.Lock()
		err := dispatch(p.root, req, &out, &diag)
		p.record(req.Args[0], out.String(), err)
		p.writer.Unlock()
		if err != nil {
			res.Error = err.Error()
		}
		res.Output, res.Diagnostic = out.String(), diag.String()
	}
	if c.SetWriteDeadline(time.Now().Add(5*time.Second)) == nil {
		_ = json.NewEncoder(c).Encode(res)
	}
}
