package presentation

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

type watchSource struct {
	unit                  ServiceState
	snapshot              Snapshot
	readErr, errorSummary error
	summary               SummaryRecord
	requested             []string
	queryCalls            int
	replaceOnSecond       bool
}

func (s *watchSource) Query(context.Context) (ServiceState, error) {
	s.queryCalls++
	r := s.unit
	if s.replaceOnSecond && s.queryCalls == 2 {
		r.InvocationID = strings.Repeat("b", 32)
	}
	return r, nil
}
func (s *watchSource) Read(context.Context) (Snapshot, error) { return s.snapshot, s.readErr }
func (s *watchSource) Summary(_ context.Context, id string, _ *artifact.ObjectReference) (SummaryRecord, error) {
	s.requested = append(s.requested, id)
	return s.summary, s.errorSummary
}

func watcherFixture() (*Watcher, *watchSource, *time.Time) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := &watchSource{unit: ServiceState{LoadState: "loaded", ActiveState: "active", InvocationID: strings.Repeat("a", 32), MainPID: 42, ControlGroup: "/system.slice/rabiv-monitor.service", BootID: "boot"}, snapshot: snapshotFixture(now), errorSummary: ErrMissing}
	w := &Watcher{Service: s, Reader: s, Reports: s, Now: func() time.Time { return now }}
	return w, s, &now
}

func TestWatchPinsSessionMonotonicCountdownAndPublishedRevisions(t *testing.T) {
	w, s, now := watcherFixture()
	first := w.Step(t.Context())
	if first.State != "live" || !first.Changed || first.Remaining != 180*time.Second {
		t.Fatalf("attach: %+v", first)
	}
	*now = now.Add(time.Second)
	u := w.Step(t.Context())
	if u.Changed || u.Remaining != 179*time.Second {
		t.Fatal("repeated revision emitted or countdown reset")
	}
	sequence := uint64(2)
	s.snapshot.Sequence = &sequence
	at := *now
	s.snapshot.UpdatedAt = &at
	u = w.Step(t.Context())
	if !u.Changed || !u.Deadline.Equal(first.Deadline) {
		t.Fatal("heartbeat reset countdown")
	}
	s.unit.InvocationID = strings.Repeat("b", 32)
	s.snapshot.SessionID = "new-session"
	u = w.Step(t.Context())
	if u.State != "stale" || len(s.requested) != 1 || s.requested[0] != "session" {
		t.Fatal("followed replacement invocation")
	}
}

func TestWatchStartupIdleMalformedAndAttachRace(t *testing.T) {
	t.Run("startup deadline", func(t *testing.T) {
		w, s, now := watcherFixture()
		s.readErr = ErrMissing
		if w.Step(t.Context()).State != "starting" {
			t.Fatal("not starting")
		}
		*now = now.Add(30 * time.Second)
		if !w.Step(t.Context()).Done {
			t.Fatal("unbounded startup")
		}
	})
	t.Run("idle", func(t *testing.T) {
		w, s, _ := watcherFixture()
		s.unit.ActiveState = "inactive"
		s.unit.MainPID = 0
		if u := w.Step(t.Context()); !errors.Is(u.Err, ErrNoSession) || !u.Done {
			t.Fatal("attached old terminal snapshot")
		}
	})
	t.Run("missing unit", func(t *testing.T) {
		w, s, _ := watcherFixture()
		s.unit.LoadState = "not-found"
		if u := w.Step(t.Context()); !errors.Is(u.Err, ErrUnavailable) || !u.Done {
			t.Fatal("missing unit treated as idle")
		}
	})
	t.Run("replacement during attach", func(t *testing.T) {
		w, s, _ := watcherFixture()
		s.replaceOnSecond = true
		if u := w.Step(t.Context()); !u.Done || u.Err == nil {
			t.Fatal("attach race accepted")
		}
	})
	t.Run("future clock", func(t *testing.T) {
		w, s, now := watcherFixture()
		future := now.Add(time.Minute)
		s.snapshot.UpdatedAt = &future
		if u := w.Step(t.Context()); u.State == "live" {
			t.Fatal("future publication accepted")
		}
	})
}

func TestWatchStaleRecoveryHasNoFabricatedACKOrFinalVerdict(t *testing.T) {
	w, s, now := watcherFixture()
	if w.Step(t.Context()).State != "live" {
		t.Fatal("attach")
	}
	*now = now.Add(11 * time.Second)
	if u := w.Step(t.Context()); u.State != "stale" || u.Done {
		t.Fatal("stale threshold")
	}
	s.summary = SummaryRecord{Value: monitor.Summary{Version: "session-report/v1", SessionID: "session", ConfigDigest: acquire.Hash(nil), PolicyDigest: acquire.Hash(nil), StartedAt: now.Add(-time.Minute), FinishedAt: *now}}
	s.errorSummary = nil
	u := w.Step(t.Context())
	if !u.Done || u.Err != nil || u.Snapshot.Origin != "committed_summary" || u.Snapshot.Sequence != nil || u.Snapshot.Terminal.SummaryRef != nil || *u.Snapshot.Terminal.Complete {
		t.Fatal("invalid committed-summary recovery")
	}
}

func TestWatchRecoveryDeadlineAndSequenceConflicts(t *testing.T) {
	w, s, now := watcherFixture()
	_ = w.Step(t.Context())
	s.snapshot.Phase = "DRAINING" // Different content at the same publication sequence.
	if u := w.Step(t.Context()); u.State != "stale" {
		t.Fatal("same-sequence mutation accepted")
	}
	*now = now.Add(15 * time.Second)
	if u := w.Step(t.Context()); !u.Done || u.Err == nil {
		t.Fatal("unbounded recovery")
	}
}

func TestActiveUnitWithoutUsableIdentityIsUnavailable(t *testing.T) {
	w, s, _ := watcherFixture()
	s.unit.ControlGroup = ""
	if u := w.Step(t.Context()); u.State != "unavailable" || u.Err == nil {
		t.Fatal("unknown active identity presented as idle")
	}
}
