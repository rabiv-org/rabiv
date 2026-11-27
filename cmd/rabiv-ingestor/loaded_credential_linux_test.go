package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLoadedCredentialRejectsAliasedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gitlab-api")
	if err := os.WriteFile(path, []byte("synthetic-token"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	r, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	b, err := readLoadedCredential(r)
	clear(b)
	if err == nil {
		t.Fatal("accepted multiply-linked credential")
	}
}

// Linux's version2 ACL encoding for the observed five-entry read-only profile,
// using an arbitrary nonroot UID rather than a deployment-specific identity.
func credentialACLFixture(t *testing.T, access byte) []byte {
	t.Helper()
	b, err := hex.DecodeString("0200000001000400ffffffff02000400e903000004000000ffffffff10000400ffffffff20000000ffffffff")
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{6, 14, 30} {
		b[offset] = access
	}
	return b
}

func TestSystemdCredentialACLRequiresExactRoleOnlyAccess(t *testing.T) {
	for _, access := range []byte{4, 5} {
		if !matchesSystemdCredentialACL(credentialACLFixture(t, access), 1001, uint16(access)) {
			t.Fatal("rejected supported root/role-only ACL")
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"empty", func([]byte) []byte { return nil }},
		{"truncated", func(b []byte) []byte { return b[:len(b)-1] }},
		{"trailing", func(b []byte) []byte { return append(b, 0) }},
		{"version", func(b []byte) []byte { b[0] = 3; return b }},
		{"invalid-tag", func(b []byte) []byte { b[4] = 3; return b }},
		{"invalid-id", func(b []byte) []byte { b[8] = 0; return b }},
		{"different-user", func(b []byte) []byte { b[16]++; return b }},
		{"root-write", func(b []byte) []byte { b[6] = 6; return b }},
		{"role-write", func(b []byte) []byte { b[14] = 6; return b }},
		{"owning-group-read", func(b []byte) []byte { b[22] = 4; return b }},
		{"mask-write", func(b []byte) []byte { b[30] = 6; return b }},
		{"other-read", func(b []byte) []byte { b[38] = 4; return b }},
		{"invalid-permissions", func(b []byte) []byte { b[14] = 8; return b }},
		{"duplicate-user-tag", func(b []byte) []byte { b[28] = 2; return b }},
		{"reordered", func(b []byte) []byte {
			first := bytes.Clone(b[4:12])
			copy(b[4:12], b[12:20])
			copy(b[12:20], first)
			return b
		}},
		{"additional-user", func(b []byte) []byte {
			extra := bytes.Clone(b[12:20])
			binary.LittleEndian.PutUint32(extra[4:], 1002)
			return append(append(b[:20:20], extra...), b[20:]...)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if matchesSystemdCredentialACL(tc.mutate(credentialACLFixture(t, 4)), 1001, 4) {
				t.Fatal("accepted unsafe or unsupported ACL")
			}
		})
	}
	for _, uid := range []uint32{0, 1002, ^uint32(0)} {
		if matchesSystemdCredentialACL(credentialACLFixture(t, 4), uid, 4) {
			t.Fatal("accepted incorrect service UID")
		}
	}
	for _, access := range []uint16{0, 1, 5, 6, 7} {
		if matchesSystemdCredentialACL(credentialACLFixture(t, 4), 1001, access) {
			t.Fatal("accepted incorrect access profile")
		}
	}
}

func TestSystemdCredentialMetadataRejectsUnsafeRepresentations(t *testing.T) {
	d := unix.Stat_t{Mode: unix.S_IFDIR | 0550}
	f := unix.Stat_t{Mode: unix.S_IFREG | 0440, Nlink: 1}
	if !systemdCredentialMetadata(d, f) {
		t.Fatal("rejected supported root-owned metadata")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*unix.Stat_t, *unix.Stat_t)
	}{
		{"directory-owner", func(d, _ *unix.Stat_t) { d.Uid = 1001 }},
		{"directory-group", func(d, _ *unix.Stat_t) { d.Gid = 1001 }},
		{"directory-type", func(d, _ *unix.Stat_t) { d.Mode = unix.S_IFREG | 0550 }},
		{"directory-write", func(d, _ *unix.Stat_t) { d.Mode |= 0020 }},
		{"directory-public", func(d, _ *unix.Stat_t) { d.Mode |= 0001 }},
		{"directory-special-bits", func(d, _ *unix.Stat_t) { d.Mode |= unix.S_ISGID }},
		{"file-owner", func(_, f *unix.Stat_t) { f.Uid = 1001 }},
		{"file-group", func(_, f *unix.Stat_t) { f.Gid = 1001 }},
		{"file-type", func(_, f *unix.Stat_t) { f.Mode = unix.S_IFIFO | 0440 }},
		{"file-write", func(_, f *unix.Stat_t) { f.Mode |= 0200 }},
		{"file-public", func(_, f *unix.Stat_t) { f.Mode |= 0004 }},
		{"file-special-bits", func(_, f *unix.Stat_t) { f.Mode |= unix.S_ISUID }},
		{"file-no-links", func(_, f *unix.Stat_t) { f.Nlink = 0 }},
		{"file-multiple-links", func(_, f *unix.Stat_t) { f.Nlink = 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, file := d, f
			tc.mutate(&dir, &file)
			if systemdCredentialMetadata(dir, file) {
				t.Fatal("accepted unsafe systemd credential metadata")
			}
		})
	}
}

func TestLoadedCredentialACLUsesBoundedDescriptorXattr(t *testing.T) {
	uid := uint32(os.Geteuid())
	if uid == 0 {
		t.Skip("descriptor ACL test requires a mapped nonroot identity")
	}
	f, err := os.CreateTemp(t.TempDir(), "acl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	fd := int(f.Fd())
	if loadedCredentialACL(fd, uid, 4) {
		t.Fatal("accepted missing ACL")
	}
	b := credentialACLFixture(t, 4)
	binary.LittleEndian.PutUint32(b[16:], uid)
	if err := unix.Fsetxattr(fd, "system.posix_acl_access", b, 0); err != nil {
		if errors.Is(err, unix.ENOTSUP) {
			t.Skip("test filesystem does not support POSIX ACLs")
		}
		t.Fatal(err)
	}
	if !loadedCredentialACL(fd, uid, 4) || loadedCredentialACL(fd, uid+1, 4) {
		t.Fatal("descriptor ACL did not bind the exact UID")
	}
	// Use the actual mapped GID; a sandbox may not map any other UID/GID.
	extra := make([]byte, 8)
	binary.LittleEndian.PutUint16(extra, 8) // ACL_GROUP
	binary.LittleEndian.PutUint16(extra[2:], 4)
	binary.LittleEndian.PutUint32(extra[4:], uint32(os.Getegid()))
	b = append(append(b[:28:28], extra...), b[28:]...)
	if err := unix.Fsetxattr(fd, "system.posix_acl_access", b, 0); err != nil {
		t.Fatal(err)
	}
	if loadedCredentialACL(fd, uid, 4) {
		t.Fatal("accepted oversized ACL with an additional group")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if loadedCredentialACL(fd, uid, 4) {
		t.Fatal("accepted invalid descriptor")
	}
}

func TestPrivateCredentialRejectsUnsafeTypesAndDirectories(t *testing.T) {
	for _, kind := range []string{"fifo", "directory", "special-bits", "writable-directory"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "gitlab-api")
			var err error
			switch kind {
			case "fifo":
				err = unix.Mkfifo(path, 0400)
			case "directory":
				err = os.Mkdir(path, 0700)
			default:
				err = os.WriteFile(path, []byte("synthetic-token"), 0400)
			}
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "special-bits":
				err = unix.Chmod(path, 04400)
			case "writable-directory":
				err = os.Chmod(dir, 0770)
			}
			if err != nil {
				t.Fatal(err)
			}
			r, err := os.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close() }()
			b, err := readLoadedCredential(r)
			clear(b)
			if err == nil {
				t.Fatal("accepted unsafe private credential")
			}
		})
	}
}
