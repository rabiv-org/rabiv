package input

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	provadapter "github.com/rabiv-org/rabiv/internal/adapters/provenance"
	"github.com/rabiv-org/rabiv/internal/adapters/syft"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
)

// This is same-UID filesystem integration with synthetic telemetry/CI/scanner
// inputs. Real immutable bytes and the genuine parsers/evaluator are exercised;
// this does not establish live job overlap, sensor coverage or OS isolation.
func TestStoredCheckpointsAndConcurrentIndependentAssessments(t *testing.T) {
	ctx := t.Context()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := correlate.Capture{Version: "runtime-capture/v1", CaptureID: "checkpoint-1", HostID: "fixture-host", BootID: "fixture-boot", Window: evidence.ObservationWindow{From: at, Until: at.Add(15 * time.Second)}, Containers: []correlate.Container{}, Events: []correlate.Event{}, Gaps: []evidence.Gap{}, Diagnostics: []correlate.Diagnostic{}}
	jobs := make([]coreInput, 3)
	targets := []collect.Target{}
	q := verify.RuntimeCheckpointRequest{SessionID: "session", CheckpointID: c.CaptureID, Sequence: 1, HostID: c.HostID, BootID: c.BootID, ConfigDigest: acquire.Hash([]byte("config")), PolicyDigest: corePolicy(t).Reference().Digest, Window: c.Window, RecordedAt: c.Window.Until, Roles: []build.ContainerRole{build.RoleBuild}, Sensors: []correlate.EventKind{correlate.ProcessExec, correlate.TCPConnect, correlate.FileWriteIntent}}
	for i, mode := range []string{"normal", "runtime_violation", "tamper"} {
		job := build.Context{Identity: build.Identity{Provider: build.GitLab, Instance: "https://ci.example", ProjectID: "5", JobID: fmt.Sprint(27 + i)}, PipelineID: fmt.Sprint(73 + i), Source: &build.SourceRevision{RepositoryURI: "https://ci.example/project", CommitSHA: strings.Repeat("a", 40), Ref: "main"}}
		jobs[i] = coreFixtureForJob(t, mode, job)
		part := coreCapture(job, at, mode)
		id := fmt.Sprintf("%016x%048x", i+1, i+1)
		part.Containers[0].ID = id
		part.Containers[0].RunnerSystemID = "runner"
		part.Containers[0].FinishedAt = nil
		c.Containers = append(c.Containers, part.Containers...)
		for _, event := range part.Events {
			event.ContainerID = id[:17+i]
			event.ExecID = fmt.Sprint("exec-", i)
			event.PID = 42 // Equal PIDs and overlapping timestamps are not identities.
			c.Events = append(c.Events, event)
		}
		handle := fmt.Sprint("job-", i)
		targets = append(targets, collect.Target{Build: job, WorkflowID: "workflow", ManifestID: "runtime-" + handle})
		q.Targets = append(q.Targets, verify.CheckpointTarget{Handle: handle, Binding: "MATCHED", Job: acquire.DiscoveredJob{Build: job, Name: mode, Status: "running", StartedAt: &jobs[i].request.JobWindow.From}})
	}
	captures, runtime, reports := fixture(t), fixture(t), fixture(t)
	var err error
	q.CaptureRef, err = collect.StoreCapture(ctx, captures, c, collect.MaxCheckpointCaptureBytes)
	if err != nil {
		t.Fatal(err)
	}
	q.RuntimeRef, err = collect.ProduceCheckpoint(ctx, captures, runtime, collect.BatchRequest{Capture: q.CaptureRef, Targets: targets, ID: "runtime-prefix", RunnerSystemID: "runner", HostID: c.HostID, BootID: c.BootID, At: q.RecordedAt, MaxCapture: collect.MaxCheckpointCaptureBytes})
	if err != nil {
		t.Fatal(err)
	}
	early, err := verify.EvaluateRuntimeCheckpoint(ctx, runtime, q, corePolicy(t))
	if err != nil || len(early.Alerts) != 2 {
		t.Fatalf("early findings: %+v %v", early, err)
	}
	for _, alert := range early.Alerts {
		if alert.Build != jobs[1].request.Build.Identity || alert.EventIndex != 3 {
			t.Fatalf("cross-job early alert: %+v", alert)
		}
	}
	ref, err := verify.PutCheckpointResult(ctx, reports, early)
	if err != nil {
		t.Fatal(err)
	}
	b, err := reports.Get(ctx, ref, verify.MaxCheckpointResultBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify.DecodeCheckpointResult(b); err != nil {
		t.Fatal(err)
	}
	// Final acquisition appends lifecycle observations; it never rewrites the
	// admitted running observations or invents a finish at the checkpoint cut.
	c.Containers = slices.Clone(c.Containers)
	for _, running := range slices.Clone(c.Containers) {
		end := at.Add(35 * time.Second)
		running.At = end
		running.FinishedAt = &end
		c.Containers = append(c.Containers, running)
	}
	c.CaptureID = "capture-final"
	c.Window.Until = at.Add(time.Minute)
	finalRef, err := collect.StoreCapture(ctx, captures, c, collect.MaxCheckpointCaptureBytes)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := collect.ProduceBatch(ctx, captures, runtime, collect.BatchRequest{Capture: finalRef, Targets: targets, ID: "runtime-final", RunnerSystemID: "runner", HostID: c.HostID, BootID: c.BootID, At: c.Window.Until, MaxCapture: collect.MaxCheckpointCaptureBytes})
	if err != nil || len(rows) != 3 {
		t.Fatalf("final batch: %+v %v", rows, err)
	}
	for i := range jobs {
		j := &jobs[i]
		j.runtime = runtime
		j.request.EvidenceRef = rows[i].Reference
		j.request.AssessmentID = fmt.Sprint("assessment-", i)
		j.request.Roles = q.Roles
		j.request.RecordedAt = c.Window.Until
		j.request.CheckpointPrefixes = []verify.RuntimePrefix{early.Prefix}
		for _, alert := range early.Alerts {
			if alert.Build == j.request.Build.Identity {
				j.request.CheckpointAlerts = append(j.request.CheckpointAlerts, alert)
			}
		}
		a := assessCore(t, *j)
		want := verify.Violation
		if i == 0 {
			want = verify.NoViolationObserved
		}
		if a.Status != want || len(a.Rules) != 9 {
			t.Fatalf("independent job %d: %+v", i, a)
		}
		if i == 1 {
			if a.RuntimeStatus != verify.Violation || a.StaticStatus != verify.NoViolationObserved || len(a.Reconciliations) != 2 {
				t.Fatalf("runtime job consumed static failure: %+v", a)
			}
			for _, outcome := range a.Reconciliations {
				if outcome.State != "CONFIRMED" {
					t.Fatalf("early finding not confirmed: %+v", outcome)
				}
			}
		} else if a.RuntimeStatus != verify.NoViolationObserved || len(a.Reconciliations) != 0 {
			t.Fatalf("runtime finding crossed jobs: %+v", a)
		}
		if i == 2 && a.StaticStatus != verify.Violation {
			t.Fatalf("static tamper disappeared: %+v", a)
		}
	}
	// Same object names across independent stores do not permit reference reuse.
	foreign := jobs[2].request
	foreign.ArtifactRef = jobs[0].request.ArtifactRef
	a, err := verify.Assess(ctx, verify.Sources{Runtime: runtime, Static: jobs[2].static}, verify.Checks{Provenance: provadapter.Parser{}.Inspect, SBOM: syft.Validate}, foreign, corePolicy(t))
	if err != nil || a.Status != verify.AssessmentError || a.RuntimeStatus != verify.NoViolationObserved {
		t.Fatalf("foreign artifact accepted or runtime lost: %+v %v", a, err)
	}
}
