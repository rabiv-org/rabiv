package launcher

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestCiphertextRequiresPrivateRootRegularSingleLink(t *testing.T) {
	base := unix.Stat_t{Mode: unix.S_IFREG | 0600, Nlink: 1, Size: 100}
	if !validCipherMetadata(base) {
		t.Fatal("valid metadata rejected")
	}
	for _, change := range []func(*unix.Stat_t){func(s *unix.Stat_t) { s.Mode = unix.S_IFLNK | 0600 }, func(s *unix.Stat_t) { s.Mode = unix.S_IFREG | 0640 }, func(s *unix.Stat_t) { s.Uid = 1000 }, func(s *unix.Stat_t) { s.Gid = 1000 }, func(s *unix.Stat_t) { s.Nlink = 2 }, func(s *unix.Stat_t) { s.Size = 0 }, func(s *unix.Stat_t) { s.Size = MaxCiphertext + 1 }} {
		st := base
		change(&st)
		if validCipherMetadata(st) {
			t.Fatalf("accepted unsafe metadata: %+v", st)
		}
	}
}

func TestAuthSuccessRequiresExplicitCompatibleAccessACK(t *testing.T) {
	for _, access := range []string{"VERIFIED", "UNVERIFIED", "UNAVAILABLE"} {
		if !validAuthACK(FetchACK{ArtifactAccess: access}) {
			t.Fatal("valid artifact access result rejected")
		}
	}
	for _, ack := range []FetchACK{{}, {ArtifactAccess: "DENIED"}, {ArtifactAccess: "ALLOW"}, {ArtifactAccess: "VERIFIED", State: "FINALIZED"}} {
		if validAuthACK(ack) {
			t.Fatal("empty/contradictory ACK could approve a credential")
		}
	}
}
