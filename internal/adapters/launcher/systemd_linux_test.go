package launcher

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/monitor"
)

func invocationFixture(op monitor.Operation) roleInvocation {
	d := deploymentFixture()
	l := Layout{ID: "session", Root: d.SessionRoot + "/session", ReportRoot: d.ReportRoot + "/session"}
	l.FetchCollector.Config.RootDir = l.Root + "/fetch-collector"
	l.Capture.Config.RootDir = l.Root + "/capture"
	l.Evidence.Config.RootDir = l.Root + "/evidence"
	l.Artifact.Config.RootDir = l.Root + "/artifacts"
	l.Assessment.Config.RootDir = l.ReportRoot + "/assessments"
	j := JobLayout{ID: "job", Root: l.Root + "/job"}
	j.FetchWorker.Config.RootDir = j.Root + "/fetch-worker"
	j.FetchFinalizer.Config.RootDir = j.Root + "/fetch-finalizer"
	return roleInvocation{Operation: op, InputPath: l.Root + "/request.json", Layout: l, Job: j, CredentialPath: d.CredentialDir + "/gitlab-api.cred"}
}

func TestFixedRolePropertiesPreserveIdentityAndSecretBoundaries(t *testing.T) {
	d := deploymentFixture()
	for _, op := range []monitor.Operation{monitor.Discover, monitor.FetchJob, monitor.AuthCheck, monitor.StartCapture, monitor.ProcessCapture, monitor.Finalize, monitor.Assess} {
		i := invocationFixture(op)
		if _, args, err := d.roleCommand(i); err != nil || len(args) != 3 || args[1] != "--request" {
			t.Fatalf("fixed command: %v %v", args, err)
		}
		properties, err := d.roleProperties(i, 180)
		if err != nil {
			t.Fatal(err)
		}
		p := map[string]string{}
		for _, property := range properties {
			key, value, _ := strings.Cut(property, "=")
			if _, exists := p[key]; exists {
				t.Fatalf("duplicate property can override protection: %s", key)
			}
			p[key] = value
		}
		if p["NoNewPrivileges"] != "yes" || p["CapabilityBoundingSet"] != "" || p["RestrictSUIDSGID"] != "yes" || !strings.Contains(p["InaccessiblePaths"], d.CredentialDir) || !strings.Contains(p["InaccessiblePaths"], d.DecisionRoot) {
			t.Fatal("missing privilege restrictions")
		}
		credentialRole := op == monitor.Discover || op == monitor.FetchJob || op == monitor.AuthCheck
		if (p["LoadCredentialEncrypted"] != "") != credentialRole {
			t.Fatal("credential crossed role boundary")
		}
		if op == monitor.ProcessCapture || op == monitor.Finalize || op == monitor.Assess {
			if p["PrivateNetwork"] != "yes" || p["IPAddressDeny"] != "any" {
				t.Fatal("missing network denial")
			}
		}
		if op == monitor.StartCapture && p["ProcSubset"] == "pid" {
			t.Fatal("boot ID hidden from Capture")
		}
	}
	bad := invocationFixture("exec")
	if _, _, err := d.roleCommand(bad); err == nil {
		t.Fatal("generic execution allowed")
	}
	bad = invocationFixture(monitor.Assess)
	bad.InputPath = "/etc/shadow"
	if _, _, err := d.roleCommand(bad); err == nil {
		t.Fatal("unassigned input path")
	}
}

func TestFetchKeepsResolverDataWithoutExposingSystemdControlSockets(t *testing.T) {
	d := deploymentFixture()
	props, err := d.roleProperties(invocationFixture(monitor.FetchJob), 180)
	if err != nil {
		t.Fatal(err)
	}
	var denied []string
	for _, p := range props {
		if value, ok := strings.CutPrefix(p, "InaccessiblePaths="); ok {
			denied = strings.Fields(value)
		}
	}
	for _, p := range denied {
		if strings.TrimPrefix(p, "-") == "/run/systemd" {
			t.Fatal("Fetch masks resolver data when /etc/resolv.conf uses /run/systemd/resolve")
		}
	}
	for _, control := range []string{"-/run/systemd/private", "-/run/systemd/io.systemd.Manager", "-/run/dbus", "-/run/user"} {
		found := false
		for _, p := range denied {
			found = found || p == control
		}
		if !found {
			t.Fatal("missing systemd control denial", control)
		}
	}
}

func TestCaptureKeepsSystemdRuntimeAndControlDenials(t *testing.T) {
	d := deploymentFixture()
	props, err := d.roleProperties(invocationFixture(monitor.StartCapture), 180)
	if err != nil {
		t.Fatal(err)
	}
	denied := strings.Join([]string{d.CredentialDir, d.DecisionRoot, "-/run/systemd/private", "-/run/systemd/io.systemd.Manager", "-/run/dbus", "-/run/user"}, " ")
	if !slices.Contains(props, "InaccessiblePaths="+denied) {
		t.Fatalf("Capture must preserve runtime setup and deny credentials, decisions and management endpoints: %v", props)
	}
	for _, expected := range []string{"User=0", "Group=0", "SupplementaryGroups=" + strconv.Itoa(d.Groups.CaptureCollector), "NoNewPrivileges=yes", "CapabilityBoundingSet=", "AmbientCapabilities="} {
		if !slices.Contains(props, expected) {
			t.Fatalf("Capture identity or privilege restriction changed: missing %s", expected)
		}
	}
}

func TestOwnedUnitStopRejectsForeignOrChangingInvocation(t *testing.T) {
	for _, tc := range []struct {
		name, marker string
		change       bool
		wantStop     bool
	}{
		{"owned", "expected", false, true}, {"foreign", "other", false, false}, {"replacement", "expected", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shows, stops := 0, 0
			run := func(_ context.Context, args ...string) (string, error) {
				if args[0] == "stop" {
					stops++
					return "", nil
				}
				shows++
				id := strings.Repeat("a", 32)
				if tc.change && shows > 1 {
					id = strings.Repeat("b", 32)
				}
				return "LoadState=loaded\nInvocationID=" + id + "\nSyslogIdentifier=" + tc.marker + "\n", nil
			}
			err := stopOwned(context.Background(), run, "fixed-owned-name", "expected", false)
			if (err == nil) != tc.wantStop || (stops == 1) != tc.wantStop {
				t.Fatalf("stop authorization: stops=%d err=%v", stops, err)
			}
		})
	}
}

func TestUnknownLateStartDoesNotBecomeProvenCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	run := func(context.Context, ...string) (string, error) {
		return "LoadState=not-found\n", errors.New("not found")
	}
	if err := stopOwned(ctx, run, "name", "marker", false); !errors.Is(err, ErrCleanup) {
		t.Fatalf("absence incorrectly proved cleanup: %v", err)
	}
}
