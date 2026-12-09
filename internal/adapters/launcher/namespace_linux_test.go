package launcher

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

func TestCaptureInputCarriesPinnedHostWitness(t *testing.T) {
	raw := []byte(`{"version":"role/v1","session_id":"session","config_path":"/session/config.json","config_digest":{"algorithm":"sha256","value":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"id":"capture-session","output_channel":"/session/capture.json","docker_socket":"/run/docker.sock","tetra_binary":"/usr/local/bin/tetra","tetragon_address":"unix:///run/tetragon/tetragon.sock","boot_id":"boot","host_pid_namespace":{"inum":42,"host_id":"host","boot_id":"boot","capture_id":"capture-session"}}`)
	var in CaptureInput
	if err := jsoninput.Decode(raw, &in, true); err != nil {
		t.Fatalf("trusted CaptureInput cannot carry the pinned witness: %v", err)
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		Witness correlate.HostPIDNamespace `json:"host_pid_namespace"`
	}
	if json.Unmarshal(b, &saved) != nil || saved.Witness != (correlate.HostPIDNamespace{Inum: 42, HostID: "host", BootID: "boot", CaptureID: "capture-session"}) {
		t.Fatal("private input dropped the witness or its identity binding")
	}
}

func TestDispatcherBindsPinnedWitnessToCaptureInput(t *testing.T) {
	for _, inum := range []uint32{0, 42, ^uint32(0)} {
		d := Dispatcher{deployment: deploymentFixture(), config: monitor.Config{HostID: "host"}, configBytes: []byte("pinned-config"), manager: roleManager{bootID: "boot", hostPIDNamespace: inum}, layout: Layout{ID: "session", ConfigPath: "/session/config.json", Capture: Channel{Path: "/session/capture.json"}}}
		in := d.captureInput()
		if in.ID != "capture-session" || in.SessionID != "session" || in.Version != "role/v1" || in.BootID != "boot" || in.ConfigDigest != acquire.Hash(d.configBytes) || in.OutputChannel != d.layout.Capture.Path || in.DockerSocket != d.deployment.DockerSocket || in.TetraBinary != d.deployment.Binaries.Tetra || in.TetragonAddress != d.deployment.TetragonAddress {
			t.Fatalf("capture metadata bypassed pinned dispatcher state: %+v", in)
		}
		want := correlate.HostPIDNamespace{}
		if inum != 0 {
			want = correlate.HostPIDNamespace{Inum: inum, HostID: "host", BootID: "boot", CaptureID: in.ID}
		}
		if in.HostPIDNamespace != want {
			t.Fatalf("witness was resampled, invented or unbound: %+v", in.HostPIDNamespace)
		}
		b, err := json.Marshal(in)
		if err != nil || len(b) > 2<<20 {
			t.Fatal("capture input exceeded existing private metadata limit", err)
		}
		if strings.Contains(string(b), "host_pid_namespace") != (inum != 0) {
			t.Fatal("absent launcher witness did not preserve optional/legacy input")
		}
		var saved CaptureInput
		if err := jsoninput.Decode(b, &saved, true); err != nil || saved != in {
			t.Fatalf("private input roundtrip lost authority context: %+v %v", saved, err)
		}
		in.HostPIDNamespace.Inum++
		if next := d.captureInput(); next.HostPIDNamespace != want {
			t.Fatal("returned role input aliases the pinned dispatcher witness")
		}
	}
}

func TestCaptureInputRejectsMalformedWitness(t *testing.T) {
	for _, raw := range []string{
		`null`, `{"inum":-1}`, `{"inum":4294967296}`, `{"inum":1.5}`,
		`{"inum":42,"inum":43}`, `{"inum":42,"host_id":null}`,
		`{"inum":42,"is_host":true}`, `{"inum":42,"boot_id":"\ud800"}`,
	} {
		var in CaptureInput
		if jsoninput.Decode([]byte(`{"host_pid_namespace":`+raw+`}`), &in, true) == nil {
			t.Fatalf("malformed private witness accepted: %s", raw)
		}
	}
}

func TestLauncherPIDNamespaceReadsSelf(t *testing.T) {
	link, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		if got := launcherPIDNamespace(syscall.Stat); got != 0 {
			t.Fatalf("unavailable namespace produced an inode: %d", got)
		}
		t.Skip("local procfs witness unavailable; target profile is not tested here")
	}
	got := launcherPIDNamespace(syscall.Stat)
	if got == 0 || link != fmt.Sprintf("pid:[%d]", got) {
		t.Fatalf("launcher did not sample its own namespace: link=%q inode=%d", link, got)
	}
}

func TestLauncherNamespaceSamplingDoesNotRequirePID1(t *testing.T) {
	for _, tc := range []struct {
		name string
		ino  uint64
		err  error
		want uint32
	}{
		{"self_available_pid1_denied", 42, nil, 42},
		{"maximum_supported", uint64(^uint32(0)), nil, ^uint32(0)},
		{"self_denied", 42, syscall.EACCES, 0},
		{"zero_inode", 0, nil, 0},
		{"out_of_range", uint64(^uint32(0)) + 1, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			stat := func(path string, ns *syscall.Stat_t) error {
				calls++
				if path != "/proc/self/ns/pid" {
					t.Errorf("launcher attempted a different process namespace: %s", path)
					return syscall.EACCES
				}
				ns.Ino = tc.ino
				return tc.err
			}
			if got := launcherPIDNamespace(stat); got != tc.want || calls != 1 {
				t.Fatalf("namespace sampling: got=%d want=%d calls=%d", got, tc.want, calls)
			}
		})
	}
}
