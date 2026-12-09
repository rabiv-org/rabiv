package launcher

import (
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
	"os"
	"strings"
	"testing"
	"time"
)

func TestReviewedDeploymentExamplesHaveCompatibleSchemas(t *testing.T) {
	dBytes, err := os.ReadFile("../../../deploy/examples/deployment.json")
	if err != nil {
		t.Fatal(err)
	}
	var d Deployment
	if jsoninput.Decode(dBytes, &d, true) != nil || d.Validate() != nil {
		t.Fatal("invalid deployment example")
	}
	cBytes, err := os.ReadFile("../../../deploy/examples/config.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := monitor.DecodeConfig(cBytes)
	if err != nil || c.ReportDirectory != d.ReportRoot || c.Deployment != DefaultDeployment || initialReservation(c) > c.Limits.MaxStoreBytes {
		t.Fatal("config/deployment examples disagree", err)
	}
	p, err := os.ReadFile("../../../deploy/examples/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = policy.Decode(p); err != nil {
		t.Fatal("invalid example policy", err)
	}
}

func TestExampleUnitLifetimesCoverMaximumSessionAndCleanup(t *testing.T) {
	d := Dispatcher{config: monitor.Config{Capture: monitor.CaptureConfig{DurationSeconds: 3600}, Limits: monitor.Limits{FinalizationSeconds: 3600}}}
	if d.Lifetime() != 7500*time.Second {
		t.Fatal("unexpected total bound")
	}
	for _, name := range []string{"rabiv-launcher@.service", "rabiv-monitor.service"} {
		b, err := os.ReadFile("../../../deploy/systemd/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "RuntimeMaxSec=7600\n") {
			t.Fatal("unit could terminate supported cleanup early")
		}
	}
}

func deploymentFixture() Deployment {
	return Deployment{SchemaVersion: 1, ConfigPath: "/etc/rabiv/config.json", SocketPath: "/run/rabiv/launcher.sock", StateRoot: "/var/lib/rabiv/control", SessionRoot: "/var/lib/rabiv/sessions", ReportRoot: "/var/lib/rabiv/reports", CredentialDir: "/var/lib/rabiv/credentials", DecisionRoot: "/var/lib/rabiv/decisions", DockerSocket: "/run/docker.sock", TetragonAddress: "unix:///run/tetragon/tetragon.sock", Sensors: []correlate.EventKind{correlate.ProcessExec, correlate.ProcessExit},
		Principals:   Principals{Controller: Principal{1101, 1201}, Fetch: Principal{1102, 1202}, Collector: Principal{1103, 1203}, Worker: Principal{1104, 1204}, Finalizer: Principal{1105, 1205}, Verifier: Principal{1106, 1206}, Operator: Principal{1107, 1207}},
		Groups:       Groups{Control: 1301, Report: 1302, FetchCollector: 1303, FetchWorker: 1304, FetchFinalizer: 1305, CaptureCollector: 1306, WorkerFinalizer: 1307, Evidence: 1308, Artifact: 1309},
		Binaries:     Binaries{Rabiv: "/usr/local/bin/rabiv", Collector: "/usr/local/libexec/rabiv/rabiv-collector", Ingestor: "/usr/local/libexec/rabiv/rabiv-ingestor", Verifier: "/usr/local/libexec/rabiv/rabiv-verifier", Syft: "/usr/local/bin/syft", Tetra: "/usr/local/bin/tetra"},
		WorkerLimits: RoleLimits{MemoryBytes: 2 << 30, CPUPercent: 100, Tasks: 64, TimeoutSeconds: 180}, ProcessingLimits: RoleLimits{MemoryBytes: 4 << 30, CPUPercent: 100, Tasks: 64, TimeoutSeconds: 180}}
}

func TestDeploymentRejectsPrivilegeAndNamespaceAliases(t *testing.T) {
	if err := deploymentFixture().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Deployment){
		func(d *Deployment) { d.Principals.Controller.UID = 0 },
		func(d *Deployment) { d.Principals.Worker.UID = d.Principals.Fetch.UID },
		func(d *Deployment) { d.Groups.Control = d.Principals.Controller.GID },
		func(d *Deployment) { d.Groups.Report = d.Groups.Artifact },
		func(d *Deployment) { d.SessionRoot = "/var/lib/rabiv/../outside" },
		func(d *Deployment) { d.SessionRoot = "/tmp/lab" },
		func(d *Deployment) { d.ReportRoot = d.SessionRoot + "/reports" },
		func(d *Deployment) { d.Binaries.Ingestor = d.SessionRoot + "/binary" },
		func(d *Deployment) { d.TetragonAddress = "tcp://unapproved.example:123" },
		func(d *Deployment) { d.SocketPath = "/run/rabiv/%n.sock" },
		func(d *Deployment) { d.WorkerLimits.TimeoutSeconds = 0 },
	} {
		d := deploymentFixture()
		change(&d)
		if d.Validate() == nil {
			t.Fatalf("accepted invalid deployment: %+v", d)
		}
	}
}

func TestJobWorkerProfilePreservesExistingIsolation(t *testing.T) {
	d := deploymentFixture()
	j := JobLayout{Root: d.SessionRoot + "/s/j", Workspace: d.SessionRoot + "/s/j/workspace"}
	j.FetchWorker.Config.RootDir = j.Root + "/fetch-worker"
	j.WorkerResult.Config.RootDir = j.Root + "/worker-result"
	p := d.workerProfile(j, 123)
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if p.UID != d.Principals.Worker.UID || p.FetchReaderGID != d.Groups.FetchWorker || p.ResultReaderGID != d.Groups.WorkerFinalizer || p.HostNetNS != 123 || p.TimeoutSeconds != 180 {
		t.Fatalf("profile mismatch: %+v", p)
	}
}
