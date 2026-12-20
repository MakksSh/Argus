package storage

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

const (
	dirFlags  = syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_DIRECTORY
	fileFlags = syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_NOCTTY
)

// absoluteRoot deliberately does not clean components before checking them.
// A symlink before a .. must not be hidden by lexical normalization.
func absoluteRoot(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("empty storage root")
	}
	if !strings.HasPrefix(path, "/") {
		wd, err := syscall.Getwd()
		if err != nil {
			return "", err
		}
		path = wd + "/" + path
	}
	return path, nil
}

// LockRoot creates missing components without ever traversing symlinks.
// Closing the returned directory releases the single-writer lease.
func LockRoot(path string) (*os.File, error) {
	abs, e := absoluteRoot(path)
	if e != nil {
		return nil, e
	}
	for part := range strings.SplitSeq(abs, "/") {
		if part == ".." {
			return nil, fmt.Errorf("parent traversal in storage root")
		}
	}
	f, e := walkRoot(abs, true)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, fmt.Errorf("state busy or locking unavailable")
	}
	return f, nil
}

func openRoot(path string) (*os.File, error) { return walkRoot(path, false) }

func walkRoot(path string, create bool) (*os.File, error) {
	fd, err := syscall.Open("/", dirFlags, 0)
	if err != nil {
		return nil, err
	}
	for component := range strings.SplitSeq(path, "/") {
		if component == "" || component == "." {
			continue
		}
		if component == ".." {
			syscall.Close(fd)
			return nil, fmt.Errorf("parent traversal in storage root")
		}
		next, err := syscall.Openat(fd, component, dirFlags, 0)
		if create && err == syscall.ENOENT {
			err = syscall.Mkdirat(fd, component, 0700)
			if err == nil || err == syscall.EEXIST {
				err = syscall.Fsync(fd)
			}
			if err == nil {
				next, err = syscall.Openat(fd, component, dirFlags, 0)
			}
		}
		syscall.Close(fd)
		if err != nil {
			return nil, fmt.Errorf("open storage root component %q: %w", component, err)
		}
		fd = next
	}
	return checkedFile(fd, "storage root", syscall.S_IFDIR|0o700)
}

func openDir(parent *os.File, name string) (*os.File, error) {
	fd, err := syscall.Openat(int(parent.Fd()), name, dirFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("open directory %s: %w", name, err)
	}
	return checkedFile(fd, name, syscall.S_IFDIR|0o700)
}

func openFile(dir *os.File, name string) (*os.File, error) {
	fd, err := syscall.Openat(int(dir.Fd()), name, fileFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s/%s: %w", dir.Name(), name, err)
	}
	return checkedFile(fd, dir.Name()+"/"+name, syscall.S_IFREG|0o600)
}

func checkedFile(fd int, name string, mode uint32) (*os.File, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("stat %s: %w", name, err)
	}
	if uint32(st.Mode) != mode || int(st.Uid) != os.Geteuid() || (mode&syscall.S_IFMT == syscall.S_IFREG && st.Nlink != 1) {
		syscall.Close(fd)
		return nil, fmt.Errorf("%s must be owner-only mode %#o, owned by this user (files must have one link)", name, mode&0o777)
	}
	return os.NewFile(uintptr(fd), name), nil
}

func readLimited(f *os.File, limit int) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > int64(limit) {
		return nil, fmt.Errorf("%s exceeds the %d-byte storage limit", f.Name(), limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("%s exceeds the %d-byte storage limit", f.Name(), limit)
	}
	return data, nil
}

func stage(dir *os.File, data []byte) error {
	fd, err := syscall.Openat(int(dir.Fd()), scratchName, syscall.O_WRONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_CREAT|syscall.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create staging file in %s: %w", dir.Name(), err)
	}
	f := os.NewFile(uintptr(fd), dir.Name()+"/"+scratchName)
	if err = f.Chmod(0o600); err == nil {
		if _, err = f.Write(data); err == nil {
			err = f.Sync()
		}
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

func publish(dir *os.File, name string) error {
	fd := int(dir.Fd())
	if err := syscall.Renameat(fd, scratchName, fd, name); err != nil {
		return fmt.Errorf("publish %s/%s: %w", dir.Name(), name, err)
	}
	return dir.Sync()
}

func remove(dir *os.File, name string) error {
	if err := syscall.Unlinkat(int(dir.Fd()), name); err != nil {
		return fmt.Errorf("remove %s/%s: %w", dir.Name(), name, err)
	}
	return dir.Sync()
}
