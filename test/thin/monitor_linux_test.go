//go:build linux && rabiv_vmtest

package thin_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	input "github.com/rabiv-org/rabiv/internal/adapters/storage/input"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/platform/process"
)

// Provisioning, service installation and live acquisition are separate approved
// operations. This suite uses only that reviewed deployment; it creates no users
// and never connects to Docker, Tetragon or GitLab. A valid control OPEN creates
// one bounded empty session layout, retained with its ID for owner cleanup.
func TestVMRestrictedControl(t *testing.T) {
	d := approvedVMDeployment(t, "RABIV_GOAL02_VM")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// A positive allowed request is required both before and after negatives;
	// service failure cannot masquerade as peer rejection.
	for _, mode := range []string{"controller", "wrong-uid", "wrong-gid", "invalid-protocol", "controller"} {
		t.Run(mode, func(t *testing.T) { runPrincipal(t, d, self, mode) })
	}
}

// Only control admission is exercised here. Actual checkpoint production,
// evaluation and OS handoffs require the separately authorized live batch.
func TestVMCheckpointControl(t *testing.T) {
	d := approvedVMDeployment(t, "RABIV_GOAL03_VM")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"checkpoint", "invalid-checkpoint", "checkpoint"} {
		t.Run(mode, func(t *testing.T) { runPrincipal(t, d, self, mode) })
	}
}

func approvedVMDeployment(t *testing.T, environment string) launcher.Deployment {
	t.Helper()
	if os.Getenv(environment) != "approved-dedicated-lab" {
		t.Skip("explicit owner-approved Ubuntu VM only")
	}
	if os.Geteuid() != 0 {
		t.Fatal("owner-approved root execution required")
	}
	osInfo, err := os.ReadFile("/etc/os-release")
	if err != nil || !strings.Contains(string(osInfo), "ID=ubuntu") || !strings.Contains(string(osInfo), `VERSION_ID="24.04"`) {
		t.Fatal("expected dedicated Ubuntu 24.04 target")
	}
	d, err := launcher.LoadDeployment(launcher.DefaultDeployment)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func runPrincipal(t *testing.T, d launcher.Deployment, self, mode string) {
	t.Helper()
	p := d.Principals.Controller
	if mode == "wrong-uid" {
		p = d.Principals.Operator
	}
	if mode == "wrong-gid" {
		p.GID = d.Principals.Operator.GID
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := []string{"--reuid", strconv.Itoa(p.UID), "--regid", strconv.Itoa(p.GID), "--groups", fmt.Sprintf("%d,%d", d.Groups.Control, d.Groups.Report), "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs", "--", self, "-test.run=^TestVMControlProbeChild$", "-test.v"}
	cmd := exec.CommandContext(ctx, "/usr/bin/setpriv", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "RABIV_GOAL02_PROBE=" + mode}
	b, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(b), "--- PASS: TestVMControlProbeChild") {
		t.Fatalf("principal probe %s: %v\n%s", mode, err, b)
	}
	t.Logf("%s", b)
}

func TestVMControlProbeChild(t *testing.T) {
	mode := os.Getenv("RABIV_GOAL02_PROBE")
	if mode == "" {
		t.Skip("fixed parent-only probe")
	}
	d, err := launcher.LoadDeployment(launcher.DefaultDeployment)
	if err != nil {
		t.Fatal(err)
	}
	p := d.Principals.Controller
	if mode == "wrong-uid" {
		p = d.Principals.Operator
	}
	if mode == "wrong-gid" {
		p.GID = d.Principals.Operator.GID
	}
	if err := process.Check(p.UID, p.GID, []int{d.Groups.Control, d.Groups.Report}); err != nil {
		t.Fatal("probe credentials not established", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if mode == "invalid-protocol" || mode == "invalid-checkpoint" {
		rejectRawExecution(t, ctx, d.SocketPath, mode == "invalid-checkpoint")
		return
	}
	c, err := launcher.Dial(ctx, d.SocketPath)
	if err != nil {
		t.Fatal("socket DAC/activation failed before peer authorization", err)
	}
	defer func() { _ = c.Close() }()
	_, raw, policy, err := d.LoadInputs()
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Execute(ctx, monitor.Request{Operation: monitor.OpenSession, ConfigDigest: acquire.Hash(raw), PolicyDigest: policy.Reference().Digest}, nil)
	if mode == "wrong-uid" || mode == "wrong-gid" {
		if err == nil || ctx.Err() != nil || errors.Is(err, monitor.ErrRequest) {
			t.Fatalf("peer rejection not demonstrated: reply=%+v error=%v deadline=%v", r, err, ctx.Err())
		}
		return
	}
	if err != nil || r.State != "COMPLETED" || r.Session == "" {
		t.Fatalf("allowed OPEN failed: %+v %v", r, err)
	}
	t.Logf("retained empty session=%s", r.Session)
	assertSessionChannelMetadata(t, d, r.Session)
	foreign, err := c.Execute(ctx, monitor.Request{Operation: monitor.Assess, Session: "foreign", Job: "foreign"}, nil)
	if err != nil || foreign.Code != "INVALID_SESSION" {
		t.Fatal("foreign binding was not refused", err)
	}
	if mode == "checkpoint" {
		assertCheckpointControl(t, ctx, c, r.Session)
	}
	assertControllerDenials(t, d, r.Session)
	reader, err := input.OpenConfig(r.ReportChannel, false)
	if err != nil {
		t.Fatal("allowed report reader failed", err)
	}
	if err = reader.Close(); err != nil {
		t.Fatal(err)
	}
	finished, err := c.Execute(ctx, monitor.Request{Operation: monitor.FinishSession, Session: r.Session}, nil)
	if err != nil || finished.State != "COMPLETED" {
		t.Fatal("finish/lock release failed", err)
	}
}

func assertSessionChannelMetadata(t *testing.T, d launcher.Deployment, sid string) {
	t.Helper()
	session, report := filepath.Join(d.SessionRoot, sid), filepath.Join(d.ReportRoot, sid)
	entries, err := os.ReadDir(session)
	if err != nil {
		t.Fatal(err)
	}
	var jobs []string
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "j-") {
			jobs = append(jobs, filepath.Join(session, entry.Name()))
		}
	}
	if len(jobs) != 1 {
		t.Fatalf("OPEN must create one bootstrap job, got %d", len(jobs))
	}
	p, g := d.Principals, d.Groups
	for _, channel := range []struct {
		path   string
		writer launcher.Principal
		group  int
	}{
		{filepath.Join(session, "capture"), launcher.Principal{}, g.CaptureCollector},
		{filepath.Join(session, "fetch-collector"), p.Fetch, g.FetchCollector},
		{filepath.Join(session, "evidence"), p.Collector, g.Evidence},
		{filepath.Join(session, "artifacts"), p.Finalizer, g.Artifact},
		{filepath.Join(report, "assessments"), p.Verifier, g.Report},
		{filepath.Join(report, "summary"), p.Controller, g.Report},
		{filepath.Join(jobs[0], "fetch-worker"), p.Fetch, g.FetchWorker},
		{filepath.Join(jobs[0], "fetch-finalizer"), p.Fetch, g.FetchFinalizer},
		{filepath.Join(jobs[0], "worker-result"), p.Worker, g.WorkerFinalizer},
	} {
		assertDirectoryMetadata(t, channel.path, launcher.Principal{}, 0755)
		assertDirectoryMetadata(t, filepath.Join(channel.path, "staging"), channel.writer, 0700)
		assertDirectoryMetadata(t, filepath.Join(channel.path, "committed"), launcher.Principal{UID: channel.writer.UID, GID: channel.group}, 02750)
	}
}

func assertDirectoryMetadata(t *testing.T, path string, p launcher.Principal, mode uint32) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	s := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || s.Uid != uint32(p.UID) || s.Gid != uint32(p.GID) || s.Mode&07777 != mode {
		t.Fatalf("directory %s uid=%d gid=%d mode=%#o; expected uid=%d gid=%d mode=%#o", path, s.Uid, s.Gid, s.Mode, p.UID, p.GID, mode)
	}
}

func assertControllerDenials(t *testing.T, d launcher.Deployment, sid string) {
	t.Helper()
	for _, path := range []string{d.CredentialDir, filepath.Join(d.SessionRoot, sid, "capture", "committed"), filepath.Join(d.SessionRoot, sid, "fetch-collector", "committed")} {
		f, err := os.Open(path)
		if err == nil {
			_ = f.Close()
			t.Fatalf("Controller could open forbidden directory %s", path)
		}
		if !errors.Is(err, os.ErrPermission) {
			t.Fatalf("expected actual DAC denial for %s, got %v", path, err)
		}
	}
	if _, err := input.OpenConfig(filepath.Join(d.SessionRoot, sid, "capture.json"), false); !errors.Is(err, input.ErrUnsafe) {
		t.Fatal("raw Store identity gate weakened", err)
	}
}

func rejectRawExecution(t *testing.T, ctx context.Context, path string, checkpoint bool) {
	t.Helper()
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err = c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// Bypass the client-side validator deliberately. The actual helper must
	// refuse unknown execution fields before running a role.
	payload := []byte(`{"version":"launcher/v1","id":"reject","operation":"exec","command":"/bin/false"}`)
	if checkpoint {
		payload = []byte(`{"version":"launcher/v1","id":"reject","operation":"evaluate_checkpoint","session":"session","reference":"/etc/shadow","checkpoint_verify":true}`)
	}
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame, uint32(len(payload)))
	copy(frame[4:], payload)
	if n, writeErr := c.Write(frame); writeErr != nil || n != len(frame) {
		t.Fatal("incomplete test request", writeErr)
	}
	var b [1]byte
	n, err := c.Read(b[:])
	if n != 0 || err == nil {
		t.Fatal("helper accepted generic execution")
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("timeout is not evidence of protocol rejection")
	}
}

func assertCheckpointControl(t *testing.T, ctx context.Context, c *launcher.Client, sid string) {
	t.Helper()
	r, err := c.Execute(ctx, monitor.Request{Operation: monitor.EvaluateCheckpoint, Session: sid}, nil)
	if err != nil || r.State != "COMPLETED" || r.Code != "NOT_READY" || r.Reference != nil {
		t.Fatalf("checkpoint before capture: %+v %v", r, err)
	}
	r, err = c.Execute(ctx, monitor.Request{Operation: monitor.EvaluateCheckpoint, Session: "foreign"}, nil)
	if err != nil || r.State != "FAILED" || r.Code != "INVALID_SESSION" {
		t.Fatalf("foreign checkpoint binding accepted: %+v %v", r, err)
	}
}
