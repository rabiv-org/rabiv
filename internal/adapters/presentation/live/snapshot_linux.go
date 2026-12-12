package live

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/platform/adminfile"
	"golang.org/x/sys/unix"
)

const Directory = "/run/rabiv-presentation/live"

type Config struct{ UID, GID, ReportGID int }

func openLive(c Config) (*os.File, error) {
	base, err := adminfile.OpenDir("/run/rabiv-presentation")
	if err != nil {
		return nil, snapshotError(err)
	}
	defer func() { _ = base.Close() }()
	if node(base, 0, 0, 0755, true) != nil {
		return nil, presentation.ErrInvalid
	}
	fd, err := unix.Openat(int(base.Fd()), "live", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, snapshotError(err)
	}
	dir := os.NewFile(uintptr(fd), "presentation-live")
	if c.UID <= 0 || c.ReportGID <= 0 || c.GID <= 0 || c.ReportGID == c.GID || node(dir, c.UID, c.ReportGID, 0750, true) != nil {
		_ = dir.Close()
		return nil, presentation.ErrInvalid
	}
	return dir, nil
}

func node(f *os.File, uid, gid int, mode uint32, directory bool) error {
	var s unix.Stat_t
	kind := uint32(unix.S_IFREG)
	if directory {
		kind = unix.S_IFDIR
	}
	if unix.Fstat(int(f.Fd()), &s) != nil || int(s.Uid) != uid || int(s.Gid) != gid || s.Mode&07777 != mode || s.Mode&unix.S_IFMT != kind || !directory && s.Nlink != 1 {
		return presentation.ErrInvalid
	}
	return nil
}

type Reader struct{ Config Config }

func (r Reader) Read(ctx context.Context) (presentation.Snapshot, error) {
	dir, err := openLive(r.Config)
	if err != nil {
		return presentation.Snapshot{}, err
	}
	defer func() { _ = dir.Close() }()
	return readSnapshot(ctx, dir, r.Config)
}

func readSnapshot(ctx context.Context, dir *os.File, c Config) (presentation.Snapshot, error) {
	var zero presentation.Snapshot
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	f, before, err := openSnapshot(dir, c)
	if err != nil {
		return zero, err
	}
	defer func() { _ = f.Close() }()
	b, err := acquire.ReadLimit(f, presentation.MaxSnapshotBytes)
	var after unix.Stat_t
	// Replacement can unlink an already validated old FD. Zero links here is
	// normal; extra hardlinks, mutation and changed permissions remain rejected.
	if err != nil || unix.Fstat(int(f.Fd()), &after) != nil || !snapshotNode(after, c) || before.Size != after.Size || before.Mtim != after.Mtim || int64(len(b)) != before.Size {
		return zero, presentation.ErrInvalid
	}
	s, err := presentation.DecodeSnapshot(b)
	if err != nil || s.Origin != "published" {
		return zero, presentation.ErrInvalid
	}
	return s, nil
}

func openSnapshot(dir *os.File, c Config) (*os.File, unix.Stat_t, error) {
	var s unix.Stat_t
	for range 4 {
		fd, err := unix.Openat(int(dir.Fd()), "status.json", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return nil, s, snapshotError(err)
		}
		f := os.NewFile(uintptr(fd), "presentation-status")
		if unix.Fstat(fd, &s) != nil || !snapshotNode(s, c) {
			_ = f.Close()
			return nil, s, presentation.ErrInvalid
		}
		if s.Nlink == 1 {
			return f, s, nil
		}
		_ = f.Close() // Replaced before the initial single-link check; no bytes read.
	}
	return nil, s, presentation.ErrUnavailable
}

func snapshotNode(s unix.Stat_t, c Config) bool {
	return int(s.Uid) == c.UID && int(s.Gid) == c.ReportGID && s.Mode&07777 == 0440 && s.Mode&unix.S_IFMT == unix.S_IFREG && s.Nlink <= 1 && s.Size >= 0 && s.Size <= presentation.MaxSnapshotBytes
}

func writeSnapshot(ctx context.Context, s presentation.Snapshot, c Config) error {
	if s.Validate() != nil {
		return presentation.ErrInvalid
	}
	b, err := json.Marshal(s)
	if err != nil || len(b) > presentation.MaxSnapshotBytes {
		return presentation.ErrInvalid
	}
	dir, err := openLive(c)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return replaceSnapshot(ctx, dir, c, s.InvocationID, b)
}

func replaceSnapshot(ctx context.Context, dir *os.File, c Config, invocation string, data []byte) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := checkEntries(dir); err != nil {
		return err
	}
	if err := checkExisting(dir, c); err != nil {
		return err
	}
	name := ".pending-" + invocation + "-" + rand.Text()
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return presentation.ErrUnavailable
	}
	f := os.NewFile(uintptr(fd), "presentation-pending")
	var own unix.Stat_t
	if unix.Fstat(fd, &own) != nil {
		_ = f.Close()
		return presentation.ErrInvalid
	}
	published := false
	defer func() {
		_ = f.Close()
		if !published {
			removeOwn(dir, name, own)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return presentation.ErrUnavailable
	}
	if err = f.Chown(-1, c.ReportGID); err != nil {
		return presentation.ErrUnavailable
	}
	if err = f.Chmod(0440); err != nil || node(f, c.UID, c.ReportGID, 0440, false) != nil {
		return presentation.ErrInvalid
	}
	if err = f.Close(); err != nil {
		return presentation.ErrUnavailable
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err = checkExisting(dir, c); err != nil {
		return err
	}
	if err = unix.Renameat(int(dir.Fd()), name, int(dir.Fd()), "status.json"); err != nil {
		return presentation.ErrUnavailable
	}
	published = true
	return nil
}

func checkEntries(dir *os.File) error {
	fd, err := unix.Openat(int(dir.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return presentation.ErrUnavailable
	}
	f := os.NewFile(uintptr(fd), "presentation-entries")
	defer func() { _ = f.Close() }()
	entries, err := f.ReadDir(33)
	if err != nil && !errors.Is(err, io.EOF) {
		return presentation.ErrUnavailable
	}
	if len(entries) > 32 {
		return presentation.ErrUnavailable
	}
	for _, entry := range entries {
		if entry.Name() != "status.json" && !strings.HasPrefix(entry.Name(), ".pending-") {
			return presentation.ErrInvalid
		}
	}
	return nil
}

func checkExisting(dir *os.File, c Config) error {
	fd, err := unix.Openat(int(dir.Fd()), "status.json", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return snapshotError(err)
	}
	f := os.NewFile(uintptr(fd), "presentation-previous")
	defer func() { _ = f.Close() }()
	return node(f, c.UID, c.ReportGID, 0440, false)
}

func removeOwn(dir *os.File, name string, own unix.Stat_t) {
	var current unix.Stat_t
	if unix.Fstatat(int(dir.Fd()), name, &current, unix.AT_SYMLINK_NOFOLLOW) == nil && current.Dev == own.Dev && current.Ino == own.Ino && current.Uid == own.Uid && current.Mode&unix.S_IFMT == unix.S_IFREG && current.Nlink == 1 {
		_ = unix.Unlinkat(int(dir.Fd()), name, 0)
	}
}

func snapshotError(err error) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return presentation.ErrMissing
	case errors.Is(err, os.ErrPermission):
		return presentation.ErrPermission
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
		return presentation.ErrInvalid
	default:
		return presentation.ErrUnavailable
	}
}
