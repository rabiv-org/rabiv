package verify

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

func checkpointFixture(t *testing.T, edit func(*correlate.Capture)) (assessmentSource, RuntimeCheckpointRequest, Request, policy.Pinned) {
	t.Helper()
	c, final := relevanceFixture()
	c.Events[0].Binary = "/bin/forbidden"
	c.Containers[0].FinishedAt = nil
	if edit != nil {
		edit(&c)
	}
	source := produceRuntime(t, c, &final, "runner", false)
	var record runtimeRecord
	if err := json.Unmarshal(source["runtime"], &record); err != nil {
		t.Fatal(err)
	}
	pinned := runtimeDenyPolicy(t)
	q := RuntimeCheckpointRequest{SessionID: "session", CheckpointID: "checkpoint-1", Sequence: 1, CaptureRef: record.CaptureRef, RuntimeRef: testReference("runtime", source["runtime"]), ConfigDigest: acquire.Hash([]byte("config")), PolicyDigest: pinned.Reference().Digest, HostID: c.HostID, BootID: c.BootID, Window: c.Window, Roles: final.Roles, Sensors: final.Sensors, RecordedAt: final.RecordedAt, Targets: []CheckpointTarget{{Handle: "job-7", Binding: "MATCHED", Job: acquire.DiscoveredJob{Build: final.Build, Name: "build", Status: "running", StartedAt: &final.JobWindow.From}}}}
	return source, q, final, pinned
}

func TestCheckpointRunningJobUsesActualStartAndSnapshotCutoff(t *testing.T) {
	source, q, final, pinned := checkpointFixture(t, nil)
	r, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, pinned)
	if err != nil || len(r.Alerts) != 1 || r.Jobs[0].State != "VIOLATION_PROVISIONAL" || q.Targets[0].Job.FinishedAt != nil {
		t.Fatalf("running checkpoint: %+v %v", r, err)
	}
	if r.Alerts[0].At != final.JobWindow.From.Add(time.Second) || r.Alerts[0].EventIndex != 0 || r.Alerts[0].ScopeID == "" {
		t.Fatalf("alert lost actual source binding: %+v", r.Alerts[0])
	}
	q.Targets[0].Job.StartedAt = nil
	r, err = EvaluateRuntimeCheckpoint(t.Context(), source, q, pinned)
	if err != nil || !slices.Contains(r.Jobs[0].Reasons, "ACTUAL_JOB_START_UNAVAILABLE") || len(r.Alerts) != 0 || r.Jobs[0].State != "INCONCLUSIVE" {
		t.Fatalf("missing actual start not retained: %+v %v", r, err)
	}
}

func TestCheckpointNeverReportsEarlyNoViolation(t *testing.T) {
	source, q, _, pinned := checkpointFixture(t, func(c *correlate.Capture) { c.Events[0].Binary = "/bin/ordinary" })
	r, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, pinned)
	if err != nil || len(r.Alerts) != 0 || r.Jobs[0].State != "PROVISIONAL" {
		t.Fatalf("early absence is not a final clean assessment: %+v %v", r, err)
	}
	if r.Version != "runtime-checkpoint-result/v1" || !slices.Contains(r.Limitations, "PROVISIONAL_RUNTIME_ONLY") {
		t.Fatalf("missing provisional boundary: %+v", r)
	}
}

func TestCheckpointStableIdentityPreservesDistinctIdenticalEvents(t *testing.T) {
	source, q, _, pinned := checkpointFixture(t, func(c *correlate.Capture) { c.Events = append(c.Events, c.Events[0]) })
	r, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, pinned)
	if err != nil || len(r.Alerts) != 2 || r.Alerts[0].ID == r.Alerts[1].ID || r.Alerts[0].EventDigest != r.Alerts[1].EventDigest {
		t.Fatalf("distinct identical records: %+v %v", r, err)
	}
	q.CheckpointID, q.Sequence = "checkpoint-2", 2
	r2, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, pinned)
	if err != nil || r2.Alerts[0].ID != r.Alerts[0].ID || r2.Alerts[1].ID != r.Alerts[1].ID {
		t.Fatalf("repeated accumulated observation changed identity: %+v %v", r2, err)
	}
}

func TestCheckpointRejectsUnattributedViolationAndRetainsUncertainty(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*correlate.Capture)
	}{
		{"unattributed", func(c *correlate.Capture) { c.Events[0].ContainerID = "" }},
		{"epoch_ambiguity", func(c *correlate.Capture) {
			o := c.Containers[0]
			start := o.StartedAt.Add(-time.Second)
			o.StartedAt = &start
			c.Containers = append(c.Containers, o)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, q, _, pinned := checkpointFixture(t, tc.edit)
			r, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, pinned)
			if err != nil || len(r.Alerts) != 0 || r.Jobs[0].State != "INCONCLUSIVE" {
				t.Fatalf("unattributed event became job finding: %+v %v", r, err)
			}
		})
	}
}

func TestCheckpointSharedRuntimeReadAndMetadataBinding(t *testing.T) {
	source, q, _, pinned := checkpointFixture(t, nil)
	count := 0
	reader := countedCheckpointSource{source: source, reads: &count}
	if _, err := EvaluateRuntimeCheckpoint(t.Context(), reader, q, pinned); err != nil || count != 1 {
		t.Fatalf("shared runtime was not read once: reads=%d err=%v", count, err)
	}
	for _, tc := range []struct {
		name string
		edit func(*RuntimeCheckpointRequest)
	}{
		{"capture", func(q *RuntimeCheckpointRequest) { q.CaptureRef.Digest = acquire.Hash([]byte("other")) }},
		{"window", func(q *RuntimeCheckpointRequest) { q.Window.Until = q.Window.Until.Add(-time.Second) }},
		{"host", func(q *RuntimeCheckpointRequest) { q.HostID = "other-host" }},
		{"policy", func(q *RuntimeCheckpointRequest) { q.PolicyDigest = acquire.Hash([]byte("other")) }},
		{"job", func(q *RuntimeCheckpointRequest) { q.Targets[0].Job.Build.Identity.JobID = "other-job" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, edited, _, _ := checkpointFixture(t, nil)
			tc.edit(&edited)
			if _, err := EvaluateRuntimeCheckpoint(t.Context(), source, edited, pinned); !errors.Is(err, ErrCheckpoint) {
				t.Fatalf("metadata substitution accepted: %v", err)
			}
		})
	}
}

type countedCheckpointSource struct {
	source assessmentSource
	reads  *int
}

func (s countedCheckpointSource) Get(ctx context.Context, ref artifact.ObjectReference, limit int64) ([]byte, error) {
	*s.reads++
	return s.source.Get(ctx, ref, limit)
}

func TestCheckpointResultStrictBoundedRoundTrip(t *testing.T) {
	source, q, _, pinned := checkpointFixture(t, nil)
	r, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, pinned)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := PutCheckpointResult(t.Context(), source, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeCheckpointResult(source[ref.ID]); err != nil {
		t.Fatal(err)
	}
	r.Alerts[0].Provisional = false
	if ValidateCheckpointResult(r) == nil {
		t.Fatal("early alert claimed finality")
	}
	r.Alerts[0].Provisional = true
	bad := append([]byte(`{"unknown":true,`), source[ref.ID][1:]...)
	if _, err = DecodeCheckpointResult(bad); err == nil {
		t.Fatal("unknown field accepted")
	}
	r.Alerts[0].Build.JobID = "other"
	if ValidateCheckpointResult(r) == nil {
		t.Fatal("altered alert identity accepted")
	}
	if MaxCheckpointRuntimeBytes != collect.MaxCheckpointEvidenceBytes {
		t.Fatal("producer and consumer checkpoint byte limits differ")
	}
}

func TestCheckpointResultRejectsMalformedWireRecords(t *testing.T) {
	source, q, _, p := checkpointFixture(t, nil)
	r, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := json.Marshal(r.Jobs)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"duplicate", append([]byte(`{"version":"runtime-checkpoint-result/v1",`), b[1:]...)},
		{"noncanonical", []byte(strings.Replace(string(b), `"version":`, `"Version":`, 1))},
		{"unsupported", []byte(strings.Replace(string(b), `"runtime-checkpoint-result/v1"`, `"runtime-checkpoint-result/v2"`, 1))},
		{"null", []byte(strings.Replace(string(b), `"jobs":`+string(jobs), `"jobs":null`, 1))},
		{"trailing", append(slices.Clone(b), []byte(` {}`)...)},
		{"incomplete", []byte(`{"version":"runtime-checkpoint-result/v1"}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeCheckpointResult(tc.data); err == nil {
				t.Fatal("malformed checkpoint accepted")
			}
		})
	}
}

func TestCheckpointAlertBoundAndFinalReconciliation(t *testing.T) {
	source, q, final, pinned := checkpointFixture(t, func(c *correlate.Capture) {
		for len(c.Events) < MaxCheckpointAlerts+4 {
			c.Events = append(c.Events, c.Events[0])
		}
	})
	r, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, pinned)
	if err != nil || len(r.Alerts) != MaxCheckpointAlerts || r.Omitted != 4 {
		t.Fatalf("checkpoint alert bound: alerts=%d omitted=%d err=%v", len(r.Alerts), r.Omitted, err)
	}
	final.CheckpointAlerts = []RuntimeAlert{r.Alerts[0]}
	a, err := Assess(t.Context(), Sources{Runtime: source}, Checks{}, final, pinned)
	if err != nil || len(a.Reconciliations) != 1 || a.Reconciliations[0].State != "CONFIRMED" {
		t.Fatalf("final reconciliation: %+v %v", a.Reconciliations, err)
	}
	final.EvidenceRef = nil
	a, err = Assess(t.Context(), Sources{Runtime: source}, Checks{}, final, pinned)
	if err != nil || a.Reconciliations[0].State != "UNRESOLVED" {
		t.Fatalf("missing final evidence withdrew alert: %+v %v", a.Reconciliations, err)
	}
}

func TestCheckpointReconciliationDoesNotDependOnDisplayedFindings(t *testing.T) {
	source, q, final, pinned := checkpointFixture(t, func(c *correlate.Capture) {
		for len(c.Events) <= MaxFindingsPerRule {
			c.Events = append(c.Events, c.Events[0])
		}
	})
	r, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, pinned)
	if err != nil {
		t.Fatal(err)
	}
	alert := r.Alerts[0]
	alert.EventIndex = MaxFindingsPerRule
	alert.ID = alertID(alert)
	final.CheckpointAlerts = []RuntimeAlert{alert}
	a, err := Assess(t.Context(), Sources{Runtime: source}, Checks{}, final, pinned)
	if err != nil || a.Rules[0].Omitted != 1 || a.Reconciliations[0].State != "CONFIRMED" {
		t.Fatalf("omitted finding failed reconciliation: %+v %v", a, err)
	}
	final.CheckpointAlerts[0].EventDigest = acquire.Hash([]byte("wrong source event"))
	final.CheckpointAlerts[0].ID = alertID(final.CheckpointAlerts[0])
	a, err = Assess(t.Context(), Sources{Runtime: source}, Checks{}, final, pinned)
	if err != nil || a.Reconciliations[0].Code != "FINAL_SOURCE_EVENT_MISMATCH" || a.Reconciliations[0].State != "UNRESOLVED" {
		t.Fatalf("source mutation confirmed: %+v %v", a.Reconciliations, err)
	}
}

func TestCheckpointRejectsOversizedResultAndLedger(t *testing.T) {
	source, q, final, pinned := checkpointFixture(t, nil)
	_, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, pinned)
	if err != nil {
		t.Fatal(err)
	}
	final.CheckpointAlerts = make([]RuntimeAlert, MaxCheckpointAlerts+1)
	if _, err = Assess(t.Context(), Sources{Runtime: source}, Checks{}, final, pinned); !errors.Is(err, ErrAssessmentRequest) {
		t.Fatalf("oversized alert ledger accepted: %v", err)
	}
	oversized := strings.Repeat(" ", MaxCheckpointResultBytes+1)
	if _, err = DecodeCheckpointResult([]byte(oversized)); err == nil {
		t.Fatal("oversized checkpoint JSON accepted")
	}
}
