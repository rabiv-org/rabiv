package monitor

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestOptionalObservationsPreserveOperationalFlowAndNotify(t *testing.T) {
	var baseKinds []string
	base, bc, br := engineFixture(t)
	base.Notify = func(e Event) { baseKinds = append(baseKinds, e.Kind) }
	before, bref, berr := base.Run(context.Background())
	e, c, r := engineFixture(t)
	var kinds, phases []string
	var timing bool
	e.Notify = func(e Event) { kinds = append(kinds, e.Kind) }
	e.Observe = func(o Observation) {
		if o.Phase != "" {
			phases = append(phases, o.Phase)
		}
		if o.NominalStart != nil {
			timing = o.NominalEnd.Sub(*o.NominalStart) == time.Duration(e.Config.Capture.DurationSeconds)*time.Second
		}
	}
	after, ref, err := e.Run(context.Background())
	if (err != nil) != (berr != nil) || ref != bref || !reflect.DeepEqual(after.Jobs, before.Jobs) || !reflect.DeepEqual(kinds, baseKinds) || !reflect.DeepEqual(c.operations, bc.operations) || after.Complete() != before.Complete() || len(r.summary.Codes) != len(br.summary.Codes) {
		t.Fatal("presentation changed core behavior", err)
	}
	want := []string{"STARTING", "CAPTURING", "DRAINING", "ACQUIRING", "PROCESSING_RUNTIME", "PROCESSING_STATIC", "ASSESSING", "FINALIZING"}
	if !timing || !reflect.DeepEqual(phases, want) {
		t.Fatalf("invented/missing phase or timing: %v", phases)
	}
}

func checkpointObservationFixture() (Engine, *sessionState, *ProvisionalSummary) {
	latest := &ProvisionalSummary{}
	e := Engine{Observe: func(o Observation) {
		if o.Checkpoints != nil {
			*latest = *o.Checkpoints
			latest.Codes = slices.Clone(o.Checkpoints.Codes)
		}
	}}
	s := &sessionState{summary: Summary{SessionID: "session", Provisional: ProvisionalSummary{Enabled: true}}, live: &sessionActivities{end: time.Now().Add(20 * time.Second)}}
	return e, s, latest
}

func TestCheckpointCounterOnlyChangesAreObserved(t *testing.T) {
	t.Run("busy requests coalesce", func(t *testing.T) {
		e, s, latest := checkpointObservationFixture()
		s.live.checkpoint = make(chan checkpointCompletion)
		e.requestCheckpoint(t.Context(), s)
		if latest.Requested != 1 || latest.Coalesced != 0 || !s.live.pending {
			t.Fatalf("pending request absent from projection: %+v", latest)
		}
		e.requestCheckpoint(t.Context(), s)
		if latest.Requested != 2 || latest.Coalesced != 1 {
			t.Fatalf("coalesced request absent from projection: %+v", latest)
		}
	})
	t.Run("insufficient deadline", func(t *testing.T) {
		e, s, latest := checkpointObservationFixture()
		e.requestCheckpoint(t.Context(), s)
		if latest.Requested != 1 || latest.Skipped != 1 || !slices.Contains(latest.Codes, "INSUFFICIENT_CHECKPOINT_DEADLINE") || s.live.checkpoint != nil {
			t.Fatalf("deadline limitation absent from projection: %+v", latest)
		}
	})
	for _, more := range []bool{false, true} {
		t.Run(fmt.Sprintf("pending after completion more=%t", more), func(t *testing.T) {
			e, s, latest := checkpointObservationFixture()
			s.summary.Provisional.Requested = 2
			s.live.pending, s.live.stopCheckpoint = true, func() {}
			e.finishCheckpoint(t.Context(), s, checkpointCompletion{reply: Reply{State: "COMPLETED", Code: "UNCHANGED"}}, more)
			if latest.Skipped != 2 || s.live.pending || !reflect.DeepEqual(*latest, s.summary.Provisional) {
				t.Fatalf("post-completion pending skip absent from projection: observed=%+v actual=%+v", latest, s.summary.Provisional)
			}
		})
	}
}

func TestDrainPublishesPendingSkipWithoutWaitingForTerminalACK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, s, latest := checkpointObservationFixture()
		s.summary.Provisional.Requested = 1
		s.live.pending = true
		s.live.checkpoint = make(chan checkpointCompletion)
		s.live.stopCheckpoint = func() {}
		clean := e.drainActivities(t.Context(), s, time.Now().Add(time.Second))
		if clean || !slices.Contains(s.summary.Codes, "BACKGROUND_CLEANUP_UNCONFIRMED") || latest.Skipped != 1 || s.live.pending {
			t.Fatalf("pending skip hidden behind missing terminal ACK: clean=%t observed=%+v actual=%+v", clean, latest, s.summary)
		}
	})
}
