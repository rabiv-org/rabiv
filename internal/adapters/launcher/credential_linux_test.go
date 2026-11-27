package launcher

import (
	"encoding/json"
	"testing"

	"github.com/rabiv-org/rabiv/internal/app/monitor"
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

func TestFetchSetupFailureACKNeverAuthorizesCredential(t *testing.T) {
	for _, code := range []string{"FETCH_REQUEST_INVALID", "FETCH_CONFIG_INVALID", "FETCH_CHANNEL_SETUP_FAILED", "FETCH_EXECUTABLE_INVALID", "FETCH_CREDENTIAL_LOAD_FAILED", "FETCH_CREDENTIAL_PIPE_FAILED", "FETCH_CHILD_START_FAILED", "FETCH_CHILD_FAILED", "FETCH_CLIENT_SETUP_FAILED"} {
		ack := FetchACK{Code: code}
		data, err := json.Marshal(ack)
		if err != nil || !knownACK(monitor.AuthCheck, data) {
			t.Fatal("explicit role failure is not a recognized terminal ACK", code)
		}
		if validAuthACK(ack) {
			t.Fatal("setup failure could authorize a credential", code)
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
