// Package adminfile pins administrator-owned configuration without following symlinks.
package adminfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var ErrUnsafe = errors.New("unsafe administrator-owned file")

// Read checks every opened ancestor and the final inode. No owner/path exception
// is exposed to callers. Administrator-controlled mounts and ACLs remain a
// deployment assumption, as with the existing channel configuration loader.
func Read(path string, limit int64) ([]byte, error) { return read(path, limit, 0) }

func read(path string, limit int64, owner uint32) ([]byte, error) {
	if limit <= 0 || limit > 1<<20 {
		return nil, ErrUnsafe
	}
	f, err := open(path, false, owner)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, ErrUnsafe
	}
	return b, nil
}

func Open(path string) (*os.File, error)    { return open(path, false, 0) }
func OpenDir(path string) (*os.File, error) { return open(path, true, 0) }

func open(path string, directory bool, owner uint32) (_ *os.File, err error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, ErrUnsafe
	}
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrUnsafe
	}
	dir := os.NewFile(uintptr(fd), "/")
	defer func() {
		if err != nil {
			_ = dir.Close()
		}
	}()
	parts := strings.Split(path[1:], "/")
	for i, name := range parts {
		if !trusted(dir, owner, true) {
			return nil, ErrUnsafe
		}
		flags := unix.O_PATH | unix.O_DIRECTORY
		if i == len(parts)-1 && !directory {
			flags = unix.O_RDONLY | unix.O_NONBLOCK
		}
		fd, err := unix.Openat(int(dir.Fd()), name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, ErrUnsafe
		}
		next := os.NewFile(uintptr(fd), name)
		_ = dir.Close()
		dir = next
	}
	if !trusted(dir, owner, directory) {
		return nil, ErrUnsafe
	}
	return dir, nil
}

func trusted(f *os.File, owner uint32, directory bool) bool {
	i, err := f.Stat()
	if err != nil {
		return false
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	return ok && s.Uid == owner && i.Mode()&0022 == 0 && i.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 && i.IsDir() == directory && (directory || i.Mode().IsRegular())
}
