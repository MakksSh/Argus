package supervisor

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const stopGrace = 750 * time.Millisecond

type child struct {
	proc      *os.Process
	digest    string
	confirmed bool
	done      <-chan struct{}
}

// launch runs only on the service's locked OS thread. The process is started
// in the foreground with a sealed config on stdin and discarded output.
func (s *service) launch(name string, confirmed bool) error {
	config, digest, err := snapshot(s.dir, name)
	if err != nil {
		return err
	}
	defer config.Close()
	cmd := exec.Command(s.binary, "run", "-config", "stdin:", "-format", "json")
	// Xray merges its confdir environment setting even with an explicit -config.
	// Suppress the alternate sources so the digest describes the sole input.
	cmd.Env = []string{}
	// The pinned loader rejects extensionless /proc paths even with -format json.
	cmd.Stdin = config
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return errors.New("could not start Xray executable")
	}
	handleErr := cmd.Process.WithHandle(func(uintptr) {})
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	s.child = &child{proc: cmd.Process, digest: digest, confirmed: confirmed, done: done}
	if handleErr != nil {
		return errors.Join(errors.New("Xray requires a process handle"), s.stopChild())
	}
	return nil
}

func (c *child) live() (bool, error) {
	var n int
	var pollErr error
	err := c.proc.WithHandle(func(handle uintptr) {
		poll := []unix.PollFd{{Fd: int32(handle), Events: unix.POLLIN}}
		for {
			n, pollErr = unix.Poll(poll, 0)
			if !errors.Is(pollErr, unix.EINTR) {
				break
			}
		}
	})
	if errors.Is(err, os.ErrProcessDone) {
		return false, nil
	}
	if err != nil || pollErr != nil {
		return false, errors.New("could not check owned Xray process")
	}
	return n == 0, nil
}

func (c *child) stop() error {
	for _, sig := range []os.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		if err := c.proc.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return errors.New("could not signal owned Xray process")
		}
		timer := time.NewTimer(stopGrace)
		select {
		case <-c.done:
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return errors.New("owned Xray process did not stop in time")
}
