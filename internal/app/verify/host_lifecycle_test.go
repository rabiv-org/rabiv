package verify

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

// Structural regression from retained A01 evidence at 9370241: seven host shim
// families, three host runc siblings each, and four container IDs/seven epochs.
// Identities/times are synthetic; this is not a replay or new live evidence.
func hostLifecycleFixture() (correlate.Capture, Request) {
	c, q := hostNamespaceFixture()
	base := c.Containers[0]
	c.Containers, c.Events = nil, nil
	window := c.Window
	q.JobWindow = &window
	for i, family := range []struct{ id, role string }{
		{"a", "cache-init"}, {"b", "cache-init"},
		{"c", "predefined"}, {"c", "predefined"}, {"c", "predefined"}, {"c", "predefined"},
		{"d", "build"},
	} {
		start := c.Window.From.Add(time.Duration(1+7*i) * time.Second)
		end := start.Add(6 * time.Second)
		o := base
		o.ID, o.RawRole, o.At, o.StartedAt, o.FinishedAt = strings.Repeat(family.id, 64), family.role, start, &start, &end
		c.Containers = append(c.Containers, o)
		add := func(e correlate.Event) {
			c.Events = append(c.Events, e)
			e.Kind, e.NativeKind, e.At = correlate.ProcessExit, "process_exit", end
			c.Events = append(c.Events, e)
		}
		launcher, shim := fmt.Sprintf("launcher-%d", i), fmt.Sprintf("shim-%d", i)
		host := correlate.Event{Kind: correlate.ProcessExec, NativeKind: "process_exec", At: start, Source: "TETRAGON", ExecID: launcher, PID: uint32(1000 + 100*i), Binary: "/usr/bin/containerd-shim-runc-v2", PIDNamespace: correlate.PIDNamespace{Inum: c.HostPIDNamespace, IsHost: true}}
		add(host)
		host.ExecID, host.ParentExecID, host.PID, host.At = shim, launcher, host.PID+1, start.Add(100*time.Millisecond)
		add(host)
		for j := range 3 {
			e := host
			e.ExecID, e.ParentExecID, e.PID, e.Binary = fmt.Sprintf("runc-%d-%d", i, j), shim, host.PID+uint32(j)+1, "/usr/bin/runc"
			e.At = start.Add(time.Duration(j+1) * time.Second)
			add(e)
		}
		binaries := []string{"/usr/bin/dumb-init"}
		if family.role == "build" {
			binaries = []string{"/bin/sh", "/bin/sh", "/bin/mkdir", "/bin/mkdir", "/bin/touch", "/bin/busybox", "/bin/busybox", "/bin/busybox", "/bin/busybox", "/bin/busybox"}
		}
		for j, binary := range binaries {
			e := host
			e.ExecID, e.ParentExecID, e.PID, e.Binary = fmt.Sprintf("container-%d-%d", i, j), shim, uint32(2000+100*i+j), binary
			e.ContainerID, e.PIDNamespace = o.ID[:7+4*i], correlate.PIDNamespace{Inum: uint32(100 + i)}
			e.At = start.Add(time.Second + time.Duration(j)*100*time.Millisecond)
			add(e)
		}
	}
	return c, q
}

func hostLifecyclePolicy(t *testing.T) policy.Pinned {
	t.Helper()
	p, err := policy.Decode([]byte(`{"schema_version":1,"id":"policy","version":"1","rules":[{"id":"allow","type":"process.allow","parameters":{"executables":["/bin/sh","/bin/mkdir","/bin/touch","/bin/busybox"]}},{"id":"deny","type":"process.deny","parameters":{"executables":["/bin/forbidden"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHostLifecycleChildAndSiblingOnlyLinkage(t *testing.T) {
	c, q := hostLifecycleFixture()
	s := produceRuntime(t, c, &q, "runner", false)
	a, err := Assess(t.Context(), Sources{Runtime: s}, Checks{}, q, hostLifecyclePolicy(t))
	if err != nil || a.Status != NoViolationObserved || len(a.Rules) != 2 {
		t.Fatalf("host lifecycle ancestry still blocks the BUILD assessment: status=%s rules=%+v err=%v", a.Status, a.Rules, err)
	}
	for _, r := range a.Rules {
		if r.Status != NoViolationObserved || r.Evaluated != 10 || len(r.Findings) != 0 || !slices.Contains(r.Reasons, "HOST_EXECUTION_OUT_OF_SCOPE") || slices.Contains(r.Reasons, "UNRESOLVED_RUNTIME_CANDIDATE") {
			t.Fatalf("lifecycle rows supplied job assurance or hid a candidate: %+v", r)
		}
	}
	var record runtimeRecord
	if json.Unmarshal(s["runtime"], &record) != nil || len(record.Result.Scopes) != 7 || len(record.Result.Events) != len(c.Events) {
		t.Fatal("producer lost the retained fixture's epochs or observations")
	}
	before := slices.Clone(record.Result.Events)
	excluded := correlate.UnattributedHostExecutions(record.Result.Events, c.HostPIDNamespace)
	for i := range 7 {
		if !excluded[fmt.Sprintf("shim-%d", i)] {
			t.Fatal("container child vetoed its host shim")
		}
		for j := range 3 {
			if !excluded[fmt.Sprintf("runc-%d-%d", i, j)] {
				t.Fatal("container sibling vetoed host runc")
			}
		}
	}
	if !slices.Equal(before, record.Result.Events) {
		t.Fatal("exclusion changed correlation")
	}
	for i, row := range record.Result.Events {
		if row.Event != c.Events[i] {
			t.Fatal("evidence changed after host classification")
		}
		if row.Event.ContainerID == "" && (row.Resolution != "NO_CONTAINER_ID" || row.ProcessObserved) {
			t.Fatal("host ancestry fabricated container attribution")
		}
	}
	if a.Runtime.Coverage != evidence.CoverageUnknown || !slices.Contains(a.Runtime.Gaps, evidence.Gap{Code: evidence.UnresolvedScope}) || len(record.Uncertainty.CaptureGaps) != 0 {
		t.Fatal("host exclusion removed shared gaps or promoted coverage")
	}
}

func lifecycleEvent(t *testing.T, c *correlate.Capture, id string, kind correlate.EventKind) *correlate.Event {
	t.Helper()
	for i := range c.Events {
		if c.Events[i].ExecID == id && c.Events[i].Kind == kind {
			return &c.Events[i]
		}
	}
	t.Fatalf("fixture is missing %s %s", id, kind)
	return nil
}

func TestHostLifecycleDirectEvidenceStillVetoes(t *testing.T) {
	for _, tc := range []struct {
		name, veto string
		edit       func(*testing.T, *correlate.Capture)
		want       Status
	}{
		{"direct_exec_container", "runc-6-0", func(t *testing.T, c *correlate.Capture) {
			lifecycleEvent(t, c, "runc-6-0", correlate.ProcessExec).ContainerID = c.Containers[6].ID[:17]
		}, Violation},
		{"direct_parent_container", "runc-6-0", func(t *testing.T, c *correlate.Capture) {
			lifecycleEvent(t, c, "shim-6", correlate.ProcessExec).ContainerID = c.Containers[6].ID[:17]
		}, Violation},
		{"exit_container_claim_outside_job_window", "runc-6-0", func(t *testing.T, c *correlate.Capture) {
			e := lifecycleEvent(t, c, "runc-6-0", correlate.ProcessExit)
			e.ContainerID, e.At = c.Containers[6].ID[:17], c.Window.Until.Add(-time.Second)
		}, Inconclusive},
		{"missing_candidate_namespace", "runc-6-0", func(t *testing.T, c *correlate.Capture) {
			lifecycleEvent(t, c, "runc-6-0", correlate.ProcessExec).PIDNamespace = correlate.PIDNamespace{}
		}, Inconclusive},
		{"conflicting_duplicate_namespace", "runc-6-0", func(t *testing.T, c *correlate.Capture) {
			e := *lifecycleEvent(t, c, "runc-6-0", correlate.ProcessExec)
			e.PIDNamespace.Inum++
			c.Events = append(c.Events, e)
		}, Inconclusive},
		{"candidate_exec_conflict", "runc-6-0", func(t *testing.T, c *correlate.Capture) {
			e := *lifecycleEvent(t, c, "runc-6-0", correlate.ProcessExec)
			e.At = e.At.Add(time.Nanosecond)
			c.Events = append(c.Events, e)
		}, Inconclusive},
		{"parent_exec_conflict", "runc-6-0", func(t *testing.T, c *correlate.Capture) {
			e := *lifecycleEvent(t, c, "shim-6", correlate.ProcessExec)
			e.At = e.At.Add(time.Nanosecond)
			c.Events = append(c.Events, e)
		}, Inconclusive},
		{"parent_namespace_unavailable", "runc-6-0", func(t *testing.T, c *correlate.Capture) {
			lifecycleEvent(t, c, "shim-6", correlate.ProcessExec).PIDNamespace = correlate.PIDNamespace{}
		}, Inconclusive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, q := hostLifecycleFixture()
			q.JobWindow.Until = c.Window.Until.Add(-5 * time.Second)
			tc.edit(t, &c)
			s := produceRuntime(t, c, &q, "runner", false)
			var record runtimeRecord
			if err := json.Unmarshal(s["runtime"], &record); err != nil {
				t.Fatal(err)
			}
			if correlate.UnattributedHostExecutions(record.Result.Events, c.HostPIDNamespace)[tc.veto] {
				t.Fatal("child/sibling exception overrode direct or contradictory evidence")
			}
			a, err := Assess(t.Context(), Sources{Runtime: s}, Checks{}, q, hostLifecyclePolicy(t))
			if err != nil || a.Status != tc.want || a.Rules[0].Status != tc.want || a.Rules[0].Evaluated < 10 {
				t.Fatalf("veto lost independent BUILD observations: status=%s rules=%+v err=%v", a.Status, a.Rules, err)
			}
			if tc.want == Violation {
				if len(a.Rules[0].Findings) != 1 || !slices.Contains(a.Rules[0].Reasons, "RUNTIME_RULE_VIOLATED") {
					t.Fatal("positive container binding did not retain its finding")
				}
			} else if len(a.Rules[0].Findings) != 0 || !slices.Contains(a.Rules[0].Reasons, "UNRESOLVED_RUNTIME_CANDIDATE") {
				t.Fatal("veto case passed for an unrelated uncertainty")
			}
		})
	}
}

func TestHostLifecycleAmbiguousChildRemainsUncertain(t *testing.T) {
	c, q := hostLifecycleFixture()
	o := c.Containers[0]
	o.ID = o.ID[:63] + "f"
	c.Containers = append(c.Containers, o)
	s := produceRuntime(t, c, &q, "runner", false)
	var record runtimeRecord
	if err := json.Unmarshal(s["runtime"], &record); err != nil {
		t.Fatal(err)
	}
	ambiguous := false
	for _, row := range record.Result.Events {
		if row.Event.ExecID == "container-0-0" && row.Event.Kind == correlate.ProcessExec {
			ambiguous = row.Resolution == "AMBIGUOUS"
		}
	}
	if !ambiguous || correlate.UnattributedHostExecutions(record.Result.Events, c.HostPIDNamespace)["container-0-0"] {
		t.Fatal("host parent rewrote or excluded ambiguous container child")
	}
	a, err := Assess(t.Context(), Sources{Runtime: s}, Checks{}, q, hostLifecyclePolicy(t))
	if err != nil || a.Status != Inconclusive || a.Rules[0].Evaluated != 10 || len(a.Rules[0].Findings) != 0 || !slices.Contains(a.Rules[0].Reasons, "UNRESOLVED_RUNTIME_CANDIDATE") {
		t.Fatalf("host exclusion hid a child's ambiguity: status=%s rules=%+v err=%v", a.Status, a.Rules, err)
	}
}

func TestHostLifecycleCheckpointAndFinalAgree(t *testing.T) {
	c, final := hostLifecycleFixture()
	c.CaptureID = "checkpoint-" + final.SessionID + "-1"
	source := produceRuntime(t, c, &final, "runner", false)
	var record runtimeRecord
	if err := json.Unmarshal(source["runtime"], &record); err != nil {
		t.Fatal(err)
	}
	p := hostLifecyclePolicy(t)
	q := RuntimeCheckpointRequest{SessionID: final.SessionID, CheckpointID: "evaluation-session-1", Sequence: 1,
		CaptureRef: record.CaptureRef, RuntimeRef: testReference("runtime", source["runtime"]),
		ConfigDigest: acquire.Hash([]byte("config")), PolicyDigest: p.Reference().Digest,
		HostID: c.HostID, BootID: c.BootID, Window: c.Window, Roles: final.Roles, Sensors: final.Sensors, RecordedAt: c.Window.Until,
		Targets: []CheckpointTarget{{Handle: "job", Binding: "MATCHED", Job: acquire.DiscoveredJob{Build: final.Build, Name: "build", Status: "running", StartedAt: &final.JobWindow.From}}}}
	early, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, p)
	if err != nil || len(early.Jobs) != 1 || early.Jobs[0].State != "PROVISIONAL" || len(early.Alerts) != 0 || !slices.Contains(early.Jobs[0].Reasons, "HOST_EXECUTION_OUT_OF_SCOPE") || slices.Contains(early.Jobs[0].Reasons, "UNRESOLVED_RUNTIME_CANDIDATE") {
		t.Fatalf("early evaluation treated host lifecycle ancestry differently: %+v %v", early, err)
	}
	c.CaptureID = "capture-" + final.SessionID
	source = produceRuntime(t, c, &final, "runner", false)
	final.CheckpointPrefixes = []RuntimePrefix{early.Prefix}
	a, err := Assess(t.Context(), Sources{Runtime: source}, Checks{}, final, p)
	if err != nil || a.Status != NoViolationObserved || a.Rules[0].Evaluated != 10 || len(a.Problems) != 0 {
		t.Fatalf("final lifecycle assessment lost checkpoint consistency: %+v %v", a, err)
	}
}
