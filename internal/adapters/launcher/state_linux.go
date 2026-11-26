package launcher

import (
	"errors"
	"os"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

var ErrBusy = errors.New("a restricted invocation is already active")
var ErrRecovery = errors.New("previous invocation requires administrator recovery")

// State is an ownership guard, not a recoverable monitoring workflow. A crash
// leaves the exclusive active marker; releasing flock alone permits no reuse.
type State struct {
	base, lock, active *os.File
	once               sync.Once
	closeErr           error
}

func BeginState(d Deployment) (*State, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || d.Validate() != nil {
		return nil, ErrUnauthorized
	}
	base, err := openBase(d.StateRoot, 0700)
	if err != nil {
		return nil, err
	}
	state, err := beginStateAt(base, 0, 0)
	if err != nil {
		_ = base.Close()
	}
	return state, err
}

func beginStateAt(base *os.File, uid, gid uint32) (*State, error) {
	fd, err := unix.Openat(int(base.Fd()), "monitor.lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, ErrDeployment
	}
	lock := os.NewFile(uintptr(fd), "monitor.lock")
	if !privateFile(lock, uid, gid) {
		_ = lock.Close()
		return nil, ErrDeployment
	}
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = lock.Close()
		return nil, ErrBusy
	}
	activeFD, err := unix.Openat(int(base.Fd()), "active", unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		_ = lock.Close()
		return nil, ErrRecovery
	}
	active := os.NewFile(uintptr(activeFD), "active")
	if !privateFile(active, uid, gid) || writeAll(active, []byte(opaque("invocation")+"\n")) != nil || active.Sync() != nil || base.Sync() != nil {
		_ = active.Close()
		_ = lock.Close()
		return nil, ErrRecovery
	}
	return &State{base: base, lock: lock, active: active}, nil
}

func privateFile(f *os.File, uid, gid uint32) bool {
	i, err := f.Stat()
	if err != nil {
		return false
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	return ok && s.Uid == uid && s.Gid == gid && s.Nlink == 1 && i.Mode().IsRegular() && i.Mode().Perm() == 0600
}

// Close retains the marker if cleanup is not established. It never deletes a
// replacement inode, even if it has the same name and plausible ownership.
func (s *State) Close(clean bool) error {
	s.once.Do(func() { s.closeErr = s.close(clean) })
	return s.closeErr
}

func (s *State) close(clean bool) error {
	defer func() { _ = s.active.Close(); _ = s.lock.Close(); _ = s.base.Close() }()
	if !clean {
		return ErrRecovery
	}
	i, err := s.active.Stat()
	if err != nil {
		return ErrRecovery
	}
	var current unix.Stat_t
	if unix.Fstatat(int(s.base.Fd()), "active", &current, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return ErrRecovery
	}
	original := i.Sys().(*syscall.Stat_t)
	if current.Dev != uint64(original.Dev) || current.Ino != original.Ino || current.Mode&unix.S_IFMT != unix.S_IFREG || current.Nlink != 1 {
		return ErrRecovery
	}
	if unix.Unlinkat(int(s.base.Fd()), "active", 0) != nil || s.base.Sync() != nil {
		return ErrRecovery
	}
	return nil
}
