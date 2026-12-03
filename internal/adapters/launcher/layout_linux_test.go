package launcher

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestHelperProfileAllowsProtectedChannelSGID(t *testing.T) {
	b, err := os.ReadFile("../../../deploy/systemd/rabiv-launcher@.service")
	if err != nil {
		t.Fatal(err)
	}
	properties := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			properties[key] = value
		}
	}
	if properties["RestrictSUIDSGID"] != "no" {
		t.Fatal("helper sandbox denies Fchmod(02750) required by protected channels")
	}
	if properties["NoNewPrivileges"] != "yes" || properties["AmbientCapabilities"] != "" {
		t.Fatal("helper privilege restrictions changed")
	}
	capabilities := strings.Fields(properties["CapabilityBoundingSet"])
	slices.Sort(capabilities)
	if !slices.Equal(capabilities, []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID"}) {
		t.Fatal("helper needs only the reviewed capabilities, including FSETID for distinct reader groups")
	}
}

func TestCreatedDirectoryKeepsExactMode(t *testing.T) {
	root := t.TempDir()
	parent, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parent.Close() }()
	p := Principal{UID: os.Geteuid(), GID: os.Getegid()}
	for _, tc := range []struct {
		name string
		mode uint32
	}{{"private", 0700}, {"root", 0755}, {"committed", 02750}} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := createDirectory(parent, tc.name, p, tc.mode)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			info, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			s := info.Sys().(*syscall.Stat_t)
			if !info.IsDir() || s.Uid != uint32(p.UID) || s.Gid != uint32(p.GID) || s.Mode&07777 != tc.mode {
				t.Fatalf("created metadata uid=%d gid=%d mode=%#o", s.Uid, s.Gid, s.Mode)
			}
		})
	}
}

func TestVerifyDirectoryRejectsUnexpectedMetadata(t *testing.T) {
	p := Principal{UID: os.Geteuid(), GID: os.Getegid()}
	for _, tc := range []struct {
		name      string
		actual    uint32
		principal Principal
		wantErr   bool
	}{
		{"assigned", 02750, p, false},
		{"stripped_sgid", 0750, p, true},
		{"wrong_uid", 02750, Principal{UID: p.UID + 1, GID: p.GID}, true},
		{"wrong_gid", 02750, Principal{UID: p.UID, GID: p.GID + 1}, true},
		{"extra_write", 02770, p, true},
		{"unexpected_suid", 06750, p, true},
		{"unexpected_sticky", 03750, p, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if err = unix.Fchmod(int(f.Fd()), tc.actual); err != nil {
				t.Fatal(err)
			}
			err = verifyDirectory(f, tc.principal, 02750)
			if (err != nil) != tc.wantErr || err != nil && !errors.Is(err, ErrDeployment) {
				t.Fatalf("directory postcondition: %v", err)
			}
		})
	}
	file, err := os.CreateTemp(t.TempDir(), "regular")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if err = file.Chmod(0700); err != nil {
		t.Fatal(err)
	}
	if err = verifyDirectory(file, p, 0700); !errors.Is(err, ErrDeployment) {
		t.Fatal("regular file accepted as a directory", err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	if err = verifyDirectory(file, p, 0700); !errors.Is(err, ErrDeployment) {
		t.Fatal("invalid descriptor accepted", err)
	}
}

func TestExclusiveLayoutDoesNotAdoptExistingResources(t *testing.T) {
	root := t.TempDir()
	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	if err := os.Mkdir(filepath.Join(root, "existing"), 0755); err != nil {
		t.Fatal(err)
	}
	p := Principal{UID: os.Getuid(), GID: os.Getgid()}
	if f, err := createDirectory(dir, "existing", p, 0700); err == nil {
		_ = f.Close()
		t.Fatal("adopted existing directory")
	}
	i, err := os.Stat(filepath.Join(root, "existing"))
	if err != nil || i.Mode().Perm() != 0755 {
		t.Fatal("modified existing directory")
	}
	if err := os.Symlink(filepath.Join(root, "existing"), filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if f, err := createDirectory(dir, "alias", p, 0700); err == nil {
		_ = f.Close()
		t.Fatal("followed alias")
	}
	for _, name := range []string{"../outside", ".", "..", "/absolute", "a/b", "a\\b", "unit%n", "a:b"} {
		if f, err := createDirectory(dir, name, p, 0700); err == nil {
			_ = f.Close()
			t.Fatalf("accepted path %q", name)
		}
	}
	// Same-UID functional probe only; distinct-role chown is a VM test.
	f, err := createDirectory(dir, "owned", p, 0700)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

func TestExclusiveRootFileDoesNotReplaceOrFollowSymlinks(t *testing.T) {
	root := t.TempDir()
	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	if err := writeExclusive(dir, "record.json", []byte("original"), 0444); err != nil {
		t.Fatal(err)
	}
	if err := writeExclusive(dir, "record.json", []byte("replacement"), 0600); err == nil {
		t.Fatal("overwrote record")
	}
	if err := os.Symlink("record.json", filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := writeExclusive(dir, "alias", []byte("replacement"), 0600); err == nil {
		t.Fatal("followed symlink")
	}
	b, err := os.ReadFile(filepath.Join(root, "record.json"))
	if err != nil || string(b) != "original" {
		t.Fatal("mutated original")
	}
}
