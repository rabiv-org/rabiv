package launcher

import (
	"os"
	"path/filepath"
	"testing"
)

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
