package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
)

func reversedSummaryFixture(t *testing.T) (*Browser, monitor.Summary, []byte) {
	t.Helper()
	b, path, s := browserFixture(t)
	s.FinishedAt = s.StartedAt.Add(-time.Minute)
	if build.ValidateTime(s.StartedAt) != nil || build.ValidateTime(s.FinishedAt) != nil {
		t.Fatal("regression requires individually valid timestamps")
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0440); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0440); err != nil {
		t.Fatal(err)
	}
	return b, s, raw
}

func TestCR02BackwardClockHistoryAndJobSelection(t *testing.T) {
	b, s, raw := reversedSummaryFixture(t)
	ref := &artifact.ObjectReference{ID: "summary-session", Digest: acquire.Hash(raw)}
	record, err := b.Summary(t.Context(), s.SessionID, ref)
	if err != nil || !record.Pinned || !bytes.Equal(record.Bytes, raw) || !record.Value.FinishedAt.Before(record.Value.StartedAt) {
		t.Fatal("valid backwards-clock summary rejected or rewritten", err)
	}
	job, err := b.Job(t.Context(), record, "21")
	if err != nil || job.Value.Job.Build.Identity.JobID != "21" {
		t.Fatal("backwards-clock summary prevents bound job selection", err)
	}
	history, err := b.List(t.Context(), 20)
	if err != nil || history.Partial || len(history.Sessions) != 1 || history.Sessions[0].SessionID != s.SessionID || !history.Sessions[0].Complete {
		t.Fatal("backwards-clock history entry discarded or completion changed", err)
	}
	ref.Digest = acquire.Hash([]byte("wrong"))
	if _, err := b.Summary(t.Context(), s.SessionID, ref); !errors.Is(err, presentation.ErrInvalid) {
		t.Error("backwards-clock exception weakened digest binding", err)
	}
}

type recoveryFrame struct{ snapshot presentation.Snapshot }

func (s recoveryFrame) Query(context.Context) (presentation.ServiceState, error) {
	return presentation.ServiceState{LoadState: "loaded", ActiveState: "active", InvocationID: s.snapshot.InvocationID, BootID: s.snapshot.BootID, MainPID: 42, ControlGroup: "/system.slice/rabiv-monitor.service"}, nil
}
func (s recoveryFrame) Read(context.Context) (presentation.Snapshot, error) { return s.snapshot, nil }

func TestCR02BackwardClockWatchRecoveryUsesOriginalBytes(t *testing.T) {
	b, summary, raw := reversedSummaryFixture(t)
	at := summary.StartedAt
	end, seq := at.Add(180*time.Second), uint64(1)
	a := presentation.NewAccumulator(128)
	a.Observe(monitor.Observation{SessionID: summary.SessionID, Phase: "CAPTURING", NominalStart: &at, NominalEnd: &end, DurationSeconds: 180})
	s := a.Freeze()
	s.Identity = presentation.Identity{SessionID: summary.SessionID, InvocationID: strings.Repeat("a", 32), BootID: "boot"}
	s.Origin, s.Sequence, s.UpdatedAt = "published", &seq, &at
	if s.Validate() != nil {
		t.Fatal("invalid recovery fixture")
	}
	source, now := recoveryFrame{snapshot: s}, at
	w := presentation.Watcher{Service: source, Reader: source, Reports: b, Now: func() time.Time { return now }}
	if w.Step(t.Context()).State != "live" {
		t.Fatal("fixture failed to attach before stale recovery")
	}
	now = now.Add(11 * time.Second)
	u := w.Step(t.Context())
	if u.Err != nil || !u.Done || u.State != "terminal" || u.Summary == nil || !bytes.Equal(u.Summary.Bytes, raw) || u.Snapshot.Origin != "committed_summary" || u.Snapshot.Sequence != nil || u.Snapshot.UpdatedAt != nil {
		t.Fatal("backwards-clock recovery rejected or invented publication facts", u.Err)
	}
}
