package verify

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
)

func TestAccumulatedCheckpointsEmitOnlyNewObservationIdentities(t *testing.T) {
	source, q, _, p := checkpointFixture(t, nil)
	first, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, p)
	if err != nil || len(first.Alerts) != 1 {
		t.Fatalf("first checkpoint: %+v %v", first, err)
	}
	source, next, _, _ := checkpointFixture(t, func(c *correlate.Capture) { c.Events = append(c.Events, c.Events[0]) })
	next.Sequence, next.CheckpointID = 2, "checkpoint-2"
	next.PreviousPrefix = &first.Prefix
	next.PreviousAlerts = first.Alerts
	second, err := EvaluateRuntimeCheckpoint(t.Context(), source, next, p)
	if err != nil || len(second.Alerts) != 1 || second.Alerts[0].EventIndex != 1 || second.Alerts[0].ID == first.Alerts[0].ID {
		t.Fatalf("new/duplicate observations: %+v %v", second, err)
	}
	next.PreviousAlerts = append(next.PreviousAlerts, second.Alerts...)
	next.Sequence, next.CheckpointID = 3, "checkpoint-3"
	next.PreviousPrefix = &second.Prefix
	third, err := EvaluateRuntimeCheckpoint(t.Context(), source, next, p)
	if err != nil || len(third.Alerts) != 0 || third.Jobs[0].State != "VIOLATION_PROVISIONAL" {
		t.Fatalf("repeat lost finding or re-emitted alert: %+v %v", third, err)
	}
}

func TestCheckpointPrefixMismatchCannotConfirmOrWithdraw(t *testing.T) {
	source, q, _, p := checkpointFixture(t, nil)
	first, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, p)
	if err != nil {
		t.Fatal(err)
	}
	source, next, final, _ := checkpointFixture(t, func(c *correlate.Capture) { c.Events[0].Binary = "/bin/ordinary" })
	next.Sequence, next.CheckpointID = 2, "checkpoint-2"
	next.PreviousPrefix = &first.Prefix
	next.PreviousAlerts = first.Alerts
	if _, err := EvaluateRuntimeCheckpoint(t.Context(), source, next, p); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("changed accumulated prefix accepted: %v", err)
	}
	final.CheckpointAlerts = first.Alerts
	final.CheckpointPrefixes = []RuntimePrefix{first.Prefix}
	a, err := Assess(t.Context(), Sources{Runtime: source}, Checks{}, final, p)
	if err != nil || a.Status != AssessmentError || len(a.Reconciliations) != 1 || a.Reconciliations[0].State != "UNRESOLVED" || a.Reconciliations[0].Code != "CHECKPOINT_EVENT_PREFIX_MISMATCH" {
		t.Fatalf("changed source prefix reconciled: %+v %v", a, err)
	}
}

func TestCheckpointFinalMetadataReconcilesWithoutInventedEpochs(t *testing.T) {
	source, q, _, p := checkpointFixture(t, nil)
	first, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, p)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, want string
		edit       func(*correlate.Capture)
		lateStart  bool
	}{
		{"ambiguous_epoch", "UNRESOLVED", func(c *correlate.Capture) {
			o := c.Containers[0]
			start := o.StartedAt.Add(-time.Second)
			o.StartedAt = &start
			c.Containers = append(c.Containers, o)
		}, false},
		{"corrected_actual_epoch", "CORRECTED", func(c *correlate.Capture) {
			start := c.Containers[0].StartedAt.Add(-time.Second)
			c.Containers[0].StartedAt = &start
		}, false},
		{"outside_actual_job_window", "WITHDRAWN", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, _, final, _ := checkpointFixture(t, tc.edit)
			final.CheckpointAlerts = first.Alerts
			final.CheckpointPrefixes = []RuntimePrefix{first.Prefix}
			if tc.lateStart {
				final.JobWindow.From = first.Alerts[0].At.Add(time.Second)
			}
			a, err := Assess(t.Context(), Sources{Runtime: source}, Checks{}, final, p)
			if err != nil || len(a.Reconciliations) != 1 || a.Reconciliations[0].State != tc.want {
				t.Fatalf("metadata reconciliation: %+v err=%v", a.Reconciliations, err)
			}
		})
	}
}

func TestCheckpointPreviousLedgerAndFutureJobStartStayConservative(t *testing.T) {
	source, q, _, p := checkpointFixture(t, nil)
	first, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, p)
	if err != nil {
		t.Fatal(err)
	}
	start := q.Window.Until.Add(time.Second)
	q.Targets[0].Job.StartedAt = &start
	r, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, p)
	if err != nil || len(r.Alerts) != 0 || r.Jobs[0].State != "INCONCLUSIVE" || !slices.Contains(r.Jobs[0].Reasons, "JOB_START_AFTER_CHECKPOINT") {
		t.Fatalf("future job accepted observations: %+v %v", r, err)
	}
	_, q, _, _ = checkpointFixture(t, nil)
	q.Sequence, q.CheckpointID = 2, "checkpoint-2"
	q.PreviousPrefix = &first.Prefix
	for _, edit := range []func(*RuntimeAlert){
		func(a *RuntimeAlert) { a.ConfigDigest = acquire.Hash([]byte("foreign-config")); a.ID = alertID(*a) },
		func(a *RuntimeAlert) { a.PolicyDigest = acquire.Hash([]byte("foreign-policy")); a.ID = alertID(*a) },
		func(a *RuntimeAlert) { a.Build.JobID = "other-job"; a.ID = alertID(*a) },
	} {
		q.PreviousAlerts = slices.Clone(first.Alerts)
		edit(&q.PreviousAlerts[0])
		if _, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, p); !errors.Is(err, ErrCheckpoint) {
			t.Fatalf("foreign previous ledger accepted: %v", err)
		}
	}
}

func TestCheckpointPrefixBindingFailureCannotSupportFinalRuntimeFinding(t *testing.T) {
	source, q, final, p := checkpointFixture(t, nil)
	early, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, p)
	if err != nil {
		t.Fatal(err)
	}
	wrong := early.Prefix
	wrong.Digest = acquire.Hash([]byte("foreign prefix"))
	final.CheckpointPrefixes = []RuntimePrefix{wrong}
	final.CheckpointAlerts = early.Alerts
	a, err := Assess(t.Context(), Sources{Runtime: source}, Checks{}, final, p)
	if err != nil || a.RuntimeStatus != AssessmentError || len(a.Rules[0].Findings) != 0 || a.Reconciliations[0].State != "UNRESOLVED" {
		t.Fatalf("contradictory prefix became a final finding: %+v %v", a, err)
	}
}

func TestCheckpointKeepsPreviousAlertsWhenRunnerBindingBecomesUncertain(t *testing.T) {
	source, q, _, p := checkpointFixture(t, nil)
	first, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, p)
	if err != nil {
		t.Fatal(err)
	}
	q.Sequence, q.CheckpointID = 2, "checkpoint-2"
	q.PreviousPrefix = &first.Prefix
	q.PreviousAlerts = first.Alerts
	q.Targets[0].Binding = "UNRESOLVED_RUNNER"
	r, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, p)
	if err != nil || len(r.Alerts) != 0 || r.Jobs[0].State != "INCONCLUSIVE" || !slices.Contains(r.Jobs[0].Reasons, "JOB_RUNNER_BINDING_UNRESOLVED") {
		t.Fatalf("uncertain runner became an attributed alert or discarded ledger: %+v %v", r, err)
	}
}
