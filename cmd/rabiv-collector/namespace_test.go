package main

import (
	"os"
	"syscall"
	"testing"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
)

func TestCaptureConfirmsOnlyPinnedLauncherWitness(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*launcher.CaptureInput, *uint32)
		want uint32
	}{
		{"confirmed", func(*launcher.CaptureInput, *uint32) {}, 42},
		{"absent_witness", func(in *launcher.CaptureInput, _ *uint32) { in.HostPIDNamespace = correlate.HostPIDNamespace{} }, 0},
		{"unavailable_launcher_witness", func(in *launcher.CaptureInput, _ *uint32) { in.HostPIDNamespace.Inum = 0 }, 0},
		{"unavailable_self_namespace", func(_ *launcher.CaptureInput, self *uint32) { *self = 0 }, 0},
		{"different_self_namespace", func(_ *launcher.CaptureInput, self *uint32) { *self = 99 }, 0},
		{"foreign_host", func(in *launcher.CaptureInput, _ *uint32) { in.HostPIDNamespace.HostID = "other" }, 0},
		{"missing_host", func(in *launcher.CaptureInput, _ *uint32) { in.HostPIDNamespace.HostID = "" }, 0},
		{"foreign_boot", func(in *launcher.CaptureInput, _ *uint32) { in.HostPIDNamespace.BootID = "other" }, 0},
		{"missing_boot", func(in *launcher.CaptureInput, _ *uint32) { in.HostPIDNamespace.BootID = "" }, 0},
		{"input_boot_differs_from_kernel", func(in *launcher.CaptureInput, _ *uint32) { in.BootID = "other" }, 0},
		{"witness_capture_substitution", func(in *launcher.CaptureInput, _ *uint32) { in.HostPIDNamespace.CaptureID = "capture-other" }, 0},
		{"session_substitution", func(in *launcher.CaptureInput, _ *uint32) { in.SessionID = "other" }, 0},
		{"missing_session", func(in *launcher.CaptureInput, _ *uint32) { in.SessionID = "" }, 0},
		{"matching_capture_ids_wrong_session", func(in *launcher.CaptureInput, _ *uint32) {
			in.ID, in.HostPIDNamespace.CaptureID = "capture-other", "capture-other"
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := launcher.CaptureInput{InputHeader: launcher.InputHeader{SessionID: "session"}, ID: "capture-session", BootID: "boot", HostPIDNamespace: correlate.HostPIDNamespace{Inum: 42, HostID: "host", BootID: "boot", CaptureID: "capture-session"}}
			self := uint32(42)
			tc.edit(&in, &self)
			if got := confirmedPIDNamespace(in, "host", "boot", self); got != tc.want {
				t.Fatalf("capture bypassed pinned witness confirmation: got=%d want=%d input=%+v self=%d", got, tc.want, in, self)
			}
		})
	}
}

func TestCaptureSelfNamespaceIsNotHostAuthority(t *testing.T) {
	link, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		if got := selfPIDNamespace(os.Readlink); got != 0 {
			t.Fatalf("unavailable self namespace was fabricated: %d", got)
		}
		t.Skip("local procfs witness unavailable; production profile is not exercised")
	}
	self := selfPIDNamespace(os.Readlink)
	if self == 0 || self != parsePIDNamespace(link) {
		t.Fatalf("self namespace read failed: link=%q inode=%d", link, self)
	}
	in := launcher.CaptureInput{InputHeader: launcher.InputHeader{SessionID: "session"}, ID: "capture-session", BootID: "boot"}
	if confirmedPIDNamespace(in, "host", "boot", self) != 0 {
		t.Fatal("readable self namespace became host identity without a launcher witness")
	}
}

func TestCaptureNamespaceConfirmationWithPID1Denied(t *testing.T) {
	for _, tc := range []struct {
		name, link string
		err        error
		want       uint32
	}{
		{"confirmed_with_pid1_denied", "pid:[42]", nil, 42},
		{"self_read_denied", "", syscall.EACCES, 0},
		{"malformed_self_link", "pid:[042]", nil, 0},
		{"different_namespace", "pid:[43]", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			readlink := func(path string) (string, error) {
				calls++
				if path != "/proc/self/ns/pid" {
					t.Errorf("Capture attempted PID 1 or another namespace: %s", path)
					return "", syscall.EACCES
				}
				return tc.link, tc.err
			}
			in := launcher.CaptureInput{InputHeader: launcher.InputHeader{SessionID: "session"}, ID: "capture-session", BootID: "boot", HostPIDNamespace: correlate.HostPIDNamespace{Inum: 42, HostID: "host", BootID: "boot", CaptureID: "capture-session"}}
			got := confirmedPIDNamespace(in, "host", "boot", selfPIDNamespace(readlink))
			if got != tc.want || calls != 1 {
				t.Fatalf("PID 1 denial prevented self confirmation or caused a guessed witness: got=%d want=%d calls=%d", got, tc.want, calls)
			}
		})
	}
}
