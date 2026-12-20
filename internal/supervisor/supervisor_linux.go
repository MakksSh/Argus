// Package supervisor runs one foreground Xray on Linux. It owns no manager
// state and boots solely from the private runtime/active.json snapshot.
package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

var errChildExited = errors.New("confirmed Xray process exited unexpectedly")

type service struct {
	dir    *os.File
	binary string
	child  *child
}

type operation struct {
	staged, restore, confirmed bool
}

// Serve holds an exclusive runtime-directory flock and serves until ctx is
// canceled or the confirmed child exits unexpectedly. The binary is a trusted
// foreground executable selected by the service operator, never by a client.
func Serve(ctx context.Context, root, binary string) error {
	if ctx.Err() != nil {
		return nil
	}
	if binary == "" {
		return errors.New("missing Xray executable path")
	}
	path, err := filepath.Abs(binary)
	if err != nil {
		return errors.New("could not resolve Xray executable path")
	}
	done := make(chan error, 1)
	go func() {
		// Linux Pdeathsig follows the creating thread. Keep this dedicated
		// thread alive for the entire service, including shutdown. If bounded
		// shutdown cannot reap the process, exiting this goroutine terminates
		// the locked thread and provides a final parent-death signal.
		runtime.LockOSThread()
		done <- serve(ctx, root, path)
	}()
	return <-done
}

func serve(ctx context.Context, root, binary string) (result error) {
	dir, err := runtimeDir(root)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("lock supervisor runtime: %w", err)
	}
	ln, cleanup, err := listenSocket(dir)
	if err != nil {
		return err
	}
	defer cleanup()
	s := service{dir: dir, binary: binary}
	defer func() { result = errors.Join(result, s.stopChild()) }()
	if err := s.launch(activeName, true); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	wireCtx, cancel := context.WithCancel(ctx)
	requests := make(chan request)
	wireDone := make(chan error, 1)
	go serveConnections(wireCtx, ln, requests, wireDone)
	defer func() {
		cancel()
		ln.Close()
		<-wireDone
	}()
	op := operation{}
	for {
		var childDone <-chan struct{}
		if s.child != nil {
			childDone = s.child.done
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-wireDone:
			wireDone <- err // Shutdown also waits for the connection worker.
			if ctx.Err() != nil {
				return nil
			}
			return err
		case <-childDone:
			confirmed := s.child.confirmed
			s.child = nil
			if confirmed && ctx.Err() == nil {
				return errChildExited
			}
		case req := <-requests:
			if ctx.Err() != nil {
				return nil
			}
			// Check the kernel as well as the Wait channel, so status/stage
			// cannot claim a process that's exited but isn't reaped yet.
			if err := s.checkChild(); err != nil {
				return err
			}
			if req.reply == nil {
				s.disconnect(op)
				op = operation{}
				continue
			}
			if err := s.command(&op, req.verb); err != nil {
				req.reply <- reply{Error: err.Error()}
			} else if s.child != nil {
				req.reply <- reply{PID: s.child.proc.Pid, Digest: s.child.digest}
			} else {
				req.reply <- reply{}
			}
		}
	}
}

func (s *service) command(op *operation, verb string) error {
	switch verb {
	case "status":
		return nil
	case "stop":
		*op = operation{confirmed: true} // No rollback or launch in this session.
		return s.stopChild()
	}
	if op.confirmed {
		return errors.New("supervisor session already confirmed")
	}
	switch verb {
	case "sync":
		// Only realign an already running confirmed process after journal
		// replay. Never turn an explicit stop into an automatic start.
		if op.staged || s.child == nil || !s.child.confirmed {
			return errors.New("sync requires a running confirmed child")
		}
		if _, err := readConfig(s.dir, activeName, io.Discard); err != nil {
			return err
		}
		if err := s.stopChild(); err != nil {
			return err
		}
		return s.launch(activeName, true)
	case "stage":
		if !op.staged {
			*op = operation{staged: true, restore: s.child != nil}
		}
		return s.stopChild()
	case "launch":
		if !op.staged || s.child != nil {
			return errors.New("launch requires a staged and stopped child")
		}
		return s.launch(pendingName, false)
	case "confirm":
		if !op.staged || s.child == nil {
			return errors.New("confirm requires a live candidate")
		}
		digest, err := readConfig(s.dir, activeName, io.Discard)
		if err != nil {
			return err
		}
		if digest != s.child.digest {
			return errors.New("candidate digest does not match active.json")
		}
		if err := s.checkChild(); err != nil {
			return err
		}
		if s.child == nil {
			return errors.New("confirm requires a live candidate")
		}
		s.child.confirmed = true
		*op = operation{confirmed: true}
		return nil
	default:
		return errors.New("unsupported supervisor command")
	}
}

func (s *service) disconnect(op operation) {
	if !op.staged {
		return
	}
	if err := s.stopChild(); err == nil && op.restore {
		// The manager may have atomically replaced active.json since stage.
		// Never restore remembered bytes or try pending.json as a fallback.
		// A failed restoration leaves the service idle for a later operation.
		_ = s.launch(activeName, true)
	}
}

func (s *service) checkChild() error {
	if s.child == nil {
		return nil
	}
	live, err := s.child.live()
	if err != nil || live {
		return err
	}
	// Let the Wait goroutine finish reaping before allowing another launch.
	<-s.child.done
	confirmed := s.child.confirmed
	s.child = nil
	if confirmed {
		return errChildExited
	}
	return nil
}

func (s *service) stopChild() error {
	if s.child == nil {
		return nil
	}
	s.child.confirmed = false // This exit is requested, not grounds for respawn.
	if err := s.child.stop(); err != nil {
		return err
	}
	s.child = nil
	return nil
}
