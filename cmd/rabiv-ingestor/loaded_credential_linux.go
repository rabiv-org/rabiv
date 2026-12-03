package main

import (
	"bytes"
	"encoding/binary"
	"os"

	"golang.org/x/sys/unix"
)

func safeLoadedCredential(directory, file *os.File) bool {
	var d, f unix.Stat_t
	uid := uint32(os.Geteuid())
	if unix.Fstat(int(directory.Fd()), &d) != nil || unix.Fstat(int(file.Fd()), &f) != nil ||
		d.Mode&unix.S_IFMT != unix.S_IFDIR || d.Mode&07022 != 0 || d.Uid != 0 && d.Uid != uid ||
		f.Mode&unix.S_IFMT != unix.S_IFREG || f.Mode&07000 != 0 || f.Nlink != 1 {
		return false
	}
	// Keep the private service-owned form. With no group/other permission bits,
	// an extended ACL cannot grant another identity effective file access.
	if f.Uid == uid && f.Mode&0077 == 0 {
		return true
	}
	return systemdCredentialMetadata(d, f) && readonlySystemdCredential(directory, file, uid)
}

func readonlySystemdCredential(directory, file *os.File, uid uint32) bool {
	// The initial directory may be O_PATH. Reopen that pinned inode, not its
	// pathname, for ACL inspection; Fgetxattr does not accept an O_PATH descriptor.
	fd, err := unix.Openat(int(directory.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(fd) }()
	var directoryFS, fileFS unix.Statfs_t
	if unix.Fstatfs(fd, &directoryFS) != nil || unix.Fstatfs(int(file.Fd()), &fileFS) != nil ||
		directoryFS.Flags&unix.ST_RDONLY == 0 || fileFS.Flags&unix.ST_RDONLY == 0 {
		return false
	}
	return loadedCredentialACL(fd, uid, 5) && loadedCredentialACL(int(file.Fd()), uid, 4)
}

func systemdCredentialMetadata(d, f unix.Stat_t) bool {
	return d.Uid == 0 && d.Gid == 0 && d.Mode == unix.S_IFDIR|0550 &&
		f.Uid == 0 && f.Gid == 0 && f.Mode == unix.S_IFREG|0440 && f.Nlink == 1
}

func loadedCredentialACL(fd int, uid uint32, access uint16) bool {
	var b [44]byte // Linux POSIX ACL header and exactly five supported entries.
	n, err := unix.Fgetxattr(fd, "system.posix_acl_access", b[:])
	return err == nil && n == len(b) && matchesSystemdCredentialACL(b[:], uid, access)
}

// Support only the observed root-owned systemd representation: root and the
// exact service UID have read (and directory search); group/other have none.
// Group mode bits encode the ACL mask, not a grant to the owning group.
func matchesSystemdCredentialACL(b []byte, uid uint32, access uint16) bool {
	if uid == 0 || uid == ^uint32(0) || access != 4 && access != 5 {
		return false
	}
	var expected [44]byte
	binary.LittleEndian.PutUint32(expected[:4], 2)
	for i, e := range []struct {
		tag, permission uint16
		id              uint32
	}{
		{1, access, ^uint32(0)},  // ACL_USER_OBJ
		{2, access, uid},         // ACL_USER
		{4, 0, ^uint32(0)},       // ACL_GROUP_OBJ
		{16, access, ^uint32(0)}, // ACL_MASK
		{32, 0, ^uint32(0)},      // ACL_OTHER
	} {
		offset := 4 + i*8
		binary.LittleEndian.PutUint16(expected[offset:], e.tag)
		binary.LittleEndian.PutUint16(expected[offset+2:], e.permission)
		binary.LittleEndian.PutUint32(expected[offset+4:], e.id)
	}
	return bytes.Equal(b, expected[:])
}
