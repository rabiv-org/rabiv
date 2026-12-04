package collect

import (
	"context"
	"encoding/json"
	"errors"
	"math/bits"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
)

func checkpointFixture(t *testing.T) *captureState {
	t.Helper()
	at := time.Now().UTC()
	budget, err := correlate.NewCaptureBudget("host", "boot", 64<<20, correlate.CaptureReserveBytes)
	if err != nil {
		t.Fatal(err)
	}
	return &captureState{config: CaptureConfig{MaxRecords: correlate.MaxCaptureRecords}, budget: budget, snapshot: correlate.Capture{Version: "runtime-capture/v1", CaptureID: "capture", HostID: "host", BootID: "boot", Window: evidence.ObservationWindow{From: at, Until: at}, Containers: []correlate.Container{}, Events: []correlate.Event{}, Gaps: []evidence.Gap{}, Diagnostics: []correlate.Diagnostic{}}, counts: map[string]uint64{}, gaps: map[evidence.GapCode]bool{}}
}

func checkpointEvent() correlate.Event {
	return correlate.Event{Kind: correlate.ProcessExec, At: time.Now().UTC(), Source: "TETRAGON", ExecID: "witness"}
}

func TestCheckpointIntervalBoundsAndInvalidConfiguration(t *testing.T) {
	for _, test := range []struct {
		duration, requested, want time.Duration
	}{
		{time.Second, time.Nanosecond, 5 * time.Second},
		{180 * time.Second, 2 * time.Second, 8 * time.Second},
		{720 * time.Second, 2 * time.Second, 30 * time.Second},
		{time.Hour, time.Second, 150 * time.Second},
		{180 * time.Second, 15 * time.Second, 15 * time.Second},
	} {
		c := CheckpointConfig{Interval: test.requested}
		if c.interval(test.duration) != test.want {
			t.Fatalf("duration=%v request=%v: got %v want %v", test.duration, test.requested, c.interval(test.duration), test.want)
		}
	}
	d := &dockerSource{t: t, stream: &lifecycle{done: make(chan struct{})}}
	c := CaptureConfig{ID: "capture", HostID: "host", BootID: "boot", Duration: time.Second, InventoryInterval: time.Second, MaxBytes: 1 << 20, MaxRecords: 100, Checkpoints: &CheckpointConfig{Interval: time.Second}}
	_, err := Capture(t.Context(), c, d, &runtimeStream{})
	if err == nil || d.subscribed {
		t.Fatal("invalid checkpoint config opened telemetry")
	}
}

func TestCheckpointFreezesAllEpochsLossAndDiagnostics(t *testing.T) {
	s := checkpointFixture(t)
	s.snapshot.HostPIDNamespace = 42
	at := s.snapshot.Window.From
	loss := uint64(7)
	s.snapshot.Events = append(s.snapshot.Events, correlate.Event{Kind: correlate.SourceLoss, At: at, Source: "TETRAGON", LossCount: &loss})
	e := checkpointEvent()
	e.PIDNamespace = correlate.PIDNamespace{Inum: 42, IsHost: true}
	s.snapshot.Events = append(s.snapshot.Events, e)
	s.snapshot.Containers = []correlate.Container{
		{ID: strings.Repeat("a", 64), At: at, StartedAt: &at, RawRole: "build", JobID: "12"},
		{ID: strings.Repeat("a", 64), At: at, StartedAt: &at, RawRole: "service", JobID: "13"},
		{ID: strings.Repeat("b", 64), At: at},
	}
	s.gaps[evidence.ScopeMetadataUnavailable] = true
	s.counts["INVENTORY_UNAVAILABLE"] = 2
	s.snapshot.Dropped = 3
	frozen := s.freezeCheckpoint()
	if len(frozen.Containers) != 3 || len(frozen.Gaps) != 1 || frozen.Diagnostics[0].Count != 2 || frozen.Dropped != 3 || frozen.Validate() != nil {
		t.Fatalf("snapshot discarded observations: %+v", frozen)
	}
	s.snapshot.Events[0].Kind = correlate.Unsupported
	s.snapshot.HostPIDNamespace = 99
	s.snapshot.Events[1].PIDNamespace.Inum = 99
	*s.snapshot.Containers[0].StartedAt = at.Add(time.Hour)
	loss = 99
	s.counts["INVENTORY_UNAVAILABLE"] = 99
	delete(s.gaps, evidence.ScopeMetadataUnavailable)
	if frozen.Events[0].Kind != correlate.SourceLoss || *frozen.Events[0].LossCount != 7 || frozen.Containers[0].StartedAt.Equal(*s.snapshot.Containers[0].StartedAt) || frozen.Diagnostics[0].Count != 2 || frozen.Gaps[0].Code != evidence.ScopeMetadataUnavailable {
		t.Fatal("checkpoint shared mutable observation state")
	}
	if frozen.HostPIDNamespace != 42 || frozen.Events[1].PIDNamespace != e.PIDNamespace {
		t.Fatal("checkpoint namespace metadata changed after freeze")
	}
}

func TestCheckpointsCoalesceWhileCaptureKeepsAdmitting(t *testing.T) {
	s := checkpointFixture(t)
	entered, release := make(chan Snapshot, 2), make(chan struct{})
	var active, maximum atomic.Int32
	p := startCheckpoints(t.Context(), &CheckpointConfig{Interval: time.Second, Publish: func(ctx context.Context, snapshot Snapshot) error {
		n := active.Add(1)
		defer active.Add(-1)
		if n > maximum.Load() {
			maximum.Store(n)
		}
		entered <- snapshot
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}}, time.Minute)
	s.checkpoints = p
	t.Cleanup(p.close)
	if !s.event(message[correlate.Event]{value: checkpointEvent()}, true) {
		t.Fatal("initial event rejected")
	}
	s.requestCheckpoint()
	first := <-entered
	for range 10 {
		if !s.event(message[correlate.Event]{value: checkpointEvent()}, true) {
			t.Fatal("slow checkpoint impeded capture admission")
		}
		s.requestCheckpoint()
	}
	if p.stats.Attempts != 1 || p.stats.Coalesced != 10 || !p.pending || len(first.Capture.Events) != 1 {
		t.Fatalf("unbounded or mutable pending work: %+v", p.stats)
	}
	close(release)
	p.complete(<-p.results())
	p.pending = false
	s.requestCheckpoint()
	second := <-entered
	p.complete(<-p.results())
	p.close()
	if second.Sequence != 2 || len(second.Capture.Events) != 11 || maximum.Load() != 1 || p.stats.Attempts != 2 || p.stats.Committed != 2 {
		t.Fatalf("coalesced snapshot lost accumulated evidence: %+v", p.stats)
	}
}

func TestCheckpointCancellationJoinsAndCountsFailureOnce(t *testing.T) {
	s := checkpointFixture(t)
	entered := make(chan struct{})
	joined := make(chan struct{})
	var completed []CheckpointStats
	p := startCheckpoints(t.Context(), &CheckpointConfig{Interval: time.Second, Publish: func(ctx context.Context, _ Snapshot) error {
		close(entered)
		<-ctx.Done()
		close(joined)
		return ctx.Err()
	}, Completed: func(stats CheckpointStats) { completed = append(completed, stats) }}, time.Minute)
	s.checkpoints = p
	s.event(message[correlate.Event]{value: checkpointEvent()}, true)
	s.requestCheckpoint()
	<-entered
	p.close()
	p.close()
	select {
	case <-joined:
	default:
		t.Fatal("publisher not joined")
	}
	if len(completed) != 1 || completed[0].Attempts != 1 || completed[0].Failed != 1 || completed[0].Committed != 0 || s.snapshot.Interrupted || len(s.gaps) != 0 {
		t.Fatalf("provisional failure changed final capture semantics: %+v", completed)
	}
}

func TestCheckpointBudgetExhaustionPreservesFinalObservations(t *testing.T) {
	for _, test := range []string{"bytes", "records", "count"} {
		t.Run(test, func(t *testing.T) {
			s := checkpointFixture(t)
			p := startCheckpoints(t.Context(), &CheckpointConfig{Interval: time.Second, Publish: func(context.Context, Snapshot) error { return errors.New("must not publish") }}, time.Minute)
			s.checkpoints = p
			t.Cleanup(p.close)
			n := MaxCheckpointRecords + 1
			event := checkpointEvent()
			if test == "bytes" {
				n, event.Binary = 33, strings.Repeat("x", 500<<10)
			}
			if test == "count" {
				n, p.stats.Attempts = 1, MaxCheckpoints
			}
			for range n {
				if !s.event(message[correlate.Event]{value: event}, true) {
					t.Fatal("provisional budget changed final admission")
				}
			}
			s.requestCheckpoint()
			if !p.stats.Exhausted || p.busy || p.stats.Skipped != 1 || len(s.snapshot.Events) != n || s.limit || s.snapshot.Dropped != 0 || s.snapshot.Interrupted {
				t.Fatalf("provisional exhaustion discarded final evidence: %+v", p.stats)
			}
			if test != "bytes" {
				return
			}
			objects := &memory{data: map[string][]byte{}}
			ref, err := StoreCapture(t.Context(), objects, s.snapshot, 64<<20)
			if err != nil {
				t.Fatal(err)
			}
			c, err := correlate.DecodeCapture(objects.data[ref.ID], 64<<20)
			if err != nil || len(c.Events) != n {
				t.Fatalf("final capture became unavailable: %v", err)
			}
		})
	}
}

func TestCheckpointDiagnosticBudgetPreservesDetailedLoss(t *testing.T) {
	s := checkpointFixture(t)
	p := startCheckpoints(t.Context(), &CheckpointConfig{Interval: time.Second, Publish: func(context.Context, Snapshot) error { return errors.New("must not publish") }}, time.Minute)
	s.checkpoints = p
	t.Cleanup(p.close)
	s.event(message[correlate.Event]{value: checkpointEvent()}, true)
	for range MaxCheckpointDiagnostics + 1 {
		if !s.readFailure("TETRAGON_RECORD_ERROR") {
			t.Fatal("provisional diagnostic bound changed final admission")
		}
	}
	s.requestCheckpoint()
	if !p.stats.Exhausted || p.busy || s.counts["TETRAGON_RECORD_ERROR"] != MaxCheckpointDiagnostics+1 || !s.gaps[evidence.ObservationInterrupted] || s.snapshot.Dropped != 0 || len(s.snapshot.Events) != 1 {
		t.Fatalf("diagnostic exhaustion hid uncertainty: %+v", p.stats)
	}
}

func TestCheckpointOutputBoundMatchesGoEncoding(t *testing.T) {
	marshal := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	id := build.Identity{Provider: build.GitLab, Instance: "http://a", ProjectID: "1"}
	id.JobID = strings.Repeat("1", int(correlate.MaxIdentityBytes)-len(marshal(id)))
	row := correlate.AttributedEvent{Event: checkpointEvent(), Resolution: "MATCHED", ScopeID: strings.Repeat("s", 70), JobID: id.JobID}
	row.Event.PIDNamespace = correlate.PIDNamespace{Inum: ^uint32(0), IsHost: true}
	if len(marshal(id)) != int(correlate.MaxIdentityBytes) || len(marshal(row))-len(marshal(row.Event)) != 1130 {
		t.Fatal("Go encoding changed the M05 per-event proof")
	}
	terms := []uint64{uint64(MaxCheckpointCaptureBytes), 1131 * MaxCheckpointRecords, 19 * MaxCheckpointDiagnostics, uint64(correlate.ScopeBudgetBytes), 4096, uint64(correlate.MaxUncertaintyBytes), 16}
	var total uint64
	for _, term := range terms {
		n, carry := bits.Add64(total, term, 0)
		if carry != 0 {
			t.Fatal("checkpoint proof overflow")
		}
		total = n
	}
	if total != 32409072 || total > uint64(MaxCheckpointEvidenceBytes) {
		t.Fatalf("checkpoint output no longer fits: %d", total)
	}
	// Final evidence keeps the established public envelope. Early bounds are
	// additional admission limits and never substitute for sink enforcement.
	perCheckpoint := uint64(MaxCheckpointCaptureBytes + MaxCheckpointEvidenceBytes + MaxCheckpointMetadataBytes + MaxCheckpointReportBytes)
	hi, writes := bits.Mul64(MaxCheckpoints, perCheckpoint)
	if hi != 0 || writes > uint64(MaxCheckpointWritesBytes) {
		t.Fatalf("checkpoint writes no longer fit: %d", writes)
	}
}
