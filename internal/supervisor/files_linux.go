package supervisor

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	socketName  = "xray.sock"
	activeName  = "active.json"
	pendingName = "pending.json"
	maxConfig   = 32 << 20 // Matches the storage limit for a runtime snapshot.
	dirFlags    = unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
)

func runtimeDir(root string) (*os.File, error) {
	if root == "" {
		return nil, errors.New("empty supervisor root")
	}
	if !strings.HasPrefix(root, "/") {
		wd, err := unix.Getwd()
		if err != nil {
			return nil, err
		}
		root = wd + "/" + root
	}
	fd, err := unix.Open("/", dirFlags|unix.O_PATH, 0)
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(root, "/") {
		switch part {
		case "", ".":
			continue
		case "..":
			_ = unix.Close(fd)
			return nil, errors.New("parent traversal in supervisor root")
		}
		next, err := unix.Openat(fd, part, dirFlags|unix.O_PATH, 0)
		_ = unix.Close(fd)
		if err != nil {
			return nil, fmt.Errorf("open supervisor root: %w", err)
		}
		fd = next
	}
	defer unix.Close(fd)
	if err := checkPrivate(fd, unix.S_IFDIR|0700); err != nil {
		return nil, fmt.Errorf("supervisor root: %w", err)
	}
	rt, err := unix.Openat(fd, "runtime", dirFlags|unix.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("open supervisor runtime: %w", err)
	}
	if err := checkPrivate(rt, unix.S_IFDIR|0700); err != nil {
		_ = unix.Close(rt)
		return nil, fmt.Errorf("supervisor runtime: %w", err)
	}
	return os.NewFile(uintptr(rt), "runtime"), nil
}

func checkPrivate(fd int, mode uint32) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if uint32(st.Mode) != mode || st.Uid != uint32(os.Geteuid()) ||
		mode&unix.S_IFMT == unix.S_IFREG && st.Nlink != 1 {
		return errors.New("unsafe type, ownership, permissions or link count")
	}
	return nil
}

func fdPath(fd uintptr) string { return "/proc/self/fd/" + strconv.FormatUint(uint64(fd), 10) }

// readConfig reads only an owner-private, single-link regular file. Opening
// relative to the pinned runtime inode avoids racing directory/path replacement.
func readConfig(dir *os.File, name string, out io.Writer) (string, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", name, err)
	}
	defer unix.Close(fd)
	if err := checkPrivate(fd, unix.S_IFREG|0600); err != nil {
		return "", fmt.Errorf("check %s: %w", name, err)
	}
	// Reopen the checked inode for reads, not a possibly replaced pathname.
	f, err := os.Open(fdPath(uintptr(fd)))
	if err != nil {
		return "", fmt.Errorf("read %s: %w", name, err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(f, maxConfig+1))
	if err != nil {
		return "", fmt.Errorf("read %s: %w", name, err)
	}
	if n > maxConfig {
		return "", fmt.Errorf("%s exceeds the runtime snapshot limit", name)
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// snapshot hands Xray a sealed copy of the exact bytes that were hashed. Both
// atomic replacement and later in-place edits leave the launched bytes intact.
func snapshot(dir *os.File, name string) (*os.File, string, error) {
	fd, err := unix.MemfdCreate("argus-xray-config", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, "", fmt.Errorf("create Xray config snapshot: %w", err)
	}
	f := os.NewFile(uintptr(fd), "xray-config")
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return nil, "", fmt.Errorf("protect Xray config snapshot: %w", err)
	}
	digest, err := readConfig(dir, name, f)
	if err == nil {
		_, err = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_WRITE|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW)
		if err != nil {
			err = fmt.Errorf("seal Xray config snapshot: %w", err)
		}
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		f.Close()
		return nil, "", err
	}
	return f, digest, nil
}
