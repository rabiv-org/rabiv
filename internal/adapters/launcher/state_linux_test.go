package launcher

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func openStateFixture(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestStateLockAndCrashMarkerHaveDifferentLifetimes(t *testing.T) {
	root := t.TempDir()
	u, g := uint32(os.Getuid()), uint32(os.Getgid())
	s, err := beginStateAt(openStateFixture(t, root), u, g)
	if err != nil {
		t.Fatal(err)
	}
	f := openStateFixture(t, root)
	if _, err = beginStateAt(f, u, g); !errors.Is(err, ErrBusy) {
		t.Fatalf("overlapping invocation: %v", err)
	}
	_ = f.Close()
	if err = s.Close(false); !errors.Is(err, ErrRecovery) {
		t.Fatal(err)
	}
	f = openStateFixture(t, root)
	if _, err = beginStateAt(f, u, g); !errors.Is(err, ErrRecovery) {
		t.Fatalf("silently reused crashed session: %v", err)
	}
	_ = f.Close()
}

func TestCleanStateReleaseAndReplacementProtection(t *testing.T) {
	root := t.TempDir()
	u, g := uint32(os.Getuid()), uint32(os.Getgid())
	s, err := beginStateAt(openStateFixture(t, root), u, g)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Close(true); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(true); err != nil {
		t.Fatalf("non-idempotent release: %v", err)
	}
	s, err = beginStateAt(openStateFixture(t, root), u, g)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(root, "active")); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "active"), []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(true); !errors.Is(err, ErrRecovery) {
		t.Fatalf("deleted replacement: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(root, "active"))
	if err != nil || string(b) != "foreign" {
		t.Fatal("foreign resource removed")
	}
}

func TestStateDoesNotFollowLockSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "other")
	if err := os.WriteFile(target, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("other", filepath.Join(root, "monitor.lock")); err != nil {
		t.Fatal(err)
	}
	f := openStateFixture(t, root)
	defer func() { _ = f.Close() }()
	if _, err := beginStateAt(f, uint32(os.Getuid()), uint32(os.Getgid())); !errors.Is(err, ErrDeployment) {
		t.Fatal(err)
	}
	b, err := os.ReadFile(target)
	if err != nil || string(b) != "unchanged" {
		t.Fatal("modified symlink target")
	}
}
