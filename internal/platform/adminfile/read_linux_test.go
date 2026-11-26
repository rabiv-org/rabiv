package adminfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReadRejectsUntrustedPathsAndBounds(t *testing.T) {
	for _, path := range []string{"relative", "/", "/etc/../etc/passwd", filepath.Join(t.TempDir(), "missing")} {
		if _, err := Read(path, 4096); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("accepted %q: %v", path, err)
		}
	}
	if _, err := Read("/proc/version", 0); !errors.Is(err, ErrUnsafe) {
		t.Fatal(err)
	}
	if _, err := Read("/proc/version", 1); !errors.Is(err, ErrUnsafe) {
		t.Fatal("unbounded read")
	}
	// Exercise the absolute walk on root-owned nonsecret kernel text, without
	// provisioning privileged fixtures or exposing an owner override to callers.
	if b, err := Read("/proc/version", 4096); err != nil || len(b) == 0 {
		t.Fatalf("trusted walk: %v", err)
	}
}

func TestDescriptorOwnershipAndType(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "config")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	owner := uint32(os.Getuid())
	if !trusted(f, owner, false) || trusted(f, owner, true) || trusted(f, owner+1, false) {
		t.Fatal("inode checks")
	}
	if err := f.Chmod(0660); err != nil {
		t.Fatal(err)
	}
	if trusted(f, owner, false) {
		t.Fatal("accepted writable file")
	}
}
