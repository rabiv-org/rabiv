package presentation

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
)

func TestCR03RecoveredEnablementPreservesOnlyKnownTrue(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, enabled := range []bool{true, false} {
		s := monitor.Summary{SessionID: "session", Version: "session-report/v1", StartedAt: at, FinishedAt: at.Add(time.Minute), ConfigDigest: acquire.Hash(nil), PolicyDigest: acquire.Hash(nil), Provisional: monitor.ProvisionalSummary{Enabled: enabled, Completed: 1, Skipped: 2}}
		identity := Identity{SessionID: s.SessionID, InvocationID: strings.Repeat("a", 32), BootID: "boot"}
		r := Recovered(s, identity, nil)
		if r.Validate() != nil || r.Checkpoints.Completed != 1 || r.Checkpoints.Skipped != 2 || r.Identity != identity || r.Sequence != nil || r.UpdatedAt != nil || r.Terminal.OperationResult != nil {
			t.Fatal("invalid recovery or fabricated publication/ACK metadata")
		}
		if enabled && (r.Checkpoints.Enabled == nil || !*r.Checkpoints.Enabled) {
			t.Error("known committed enablement lost")
		}
		if !enabled && r.Checkpoints.Enabled != nil {
			t.Error("historical false promoted into known disabled (CR06)")
		}
	}
}

func TestCR04SafeTextScanCeilingDoesNotSplitValidRunes(t *testing.T) {
	for _, n := range []int{181, 182} {
		got, cut := SafeText(strings.Repeat("\u202e", n), 64)
		if got != "" || cut != (n == 182) {
			t.Errorf("%d bidi runes: artificial replacement or incorrect truncation", n)
		}
	}
	prefix := strings.Repeat("\u202e", 181)
	for _, runeText := range []string{"é", "界", "😀"} {
		got, cut := SafeText(prefix+runeText+"not-scanned", 64)
		if got != "" || !cut || !utf8.ValidString(got) {
			t.Errorf("split %d-byte rune was rendered instead of bounded truncation", len(runeText))
		}
	}
	got, cut := SafeText(strings.Repeat("\u202e", 180)+"😀"+"not-scanned", 64)
	if got != "😀" || !cut {
		t.Error("complete rune ending at the ceiling was lost")
	}
}

func TestCR04SafeTextRetainsGenuineMalformedInputHandling(t *testing.T) {
	for _, input := range []string{"\xff", "\xe2", "\ufffd"} {
		got, cut := SafeText(input, 64)
		if got != "\ufffd" || cut {
			t.Error("malformed-input or literal replacement handling changed")
		}
	}
	input := strings.Repeat("\u202e", 181) + "\xff"
	if got, cut := SafeText(input, 64); got != "\ufffd" || cut {
		t.Error("genuinely invalid final byte was silently discarded")
	}
	if got, cut := SafeText(strings.Repeat("\u202e", 180)+"ABCD"+"DO_NOT_SCAN", 64); got != "ABCD" || !cut {
		t.Error("scan ceiling bypassed")
	}
}

type delayedFrameReader func(context.Context) (Snapshot, error)

func (f delayedFrameReader) Read(ctx context.Context) (Snapshot, error) { return f(ctx) }

func TestCR05ReceiptTimeAfterDelayedFrameRead(t *testing.T) {
	w, s, now := watcherFixture()
	started := *now
	w.Reader = delayedFrameReader(func(context.Context) (Snapshot, error) {
		*now = now.Add(5 * time.Second)
		at := *now
		s.snapshot.UpdatedAt = &at
		return s.snapshot, nil
	})
	u := w.Step(t.Context())
	if u.State != "live" || u.Err != nil || u.Remaining != 175*time.Second || !w.lastReceived.Equal(*now) || !w.started.Equal(started) {
		t.Fatal("new frame validated or timed against pre-read observation time")
	}
	if !u.Deadline.Equal(*s.snapshot.Capture.NominalEnd) {
		t.Error("delayed receipt reset nominal capture deadline")
	}
}

func TestCR05DelayedReadsRetainFutureAndStaleGuards(t *testing.T) {
	for _, future := range []bool{false, true} {
		w, s, now := watcherFixture()
		w.Reader = delayedFrameReader(func(context.Context) (Snapshot, error) {
			*now = now.Add(11 * time.Second)
			if future {
				at := now.Add(3 * time.Second)
				s.snapshot.UpdatedAt = &at
			}
			return s.snapshot, nil
		})
		u := w.Step(t.Context())
		if u.State == "live" || u.Snapshot != nil || w.last != nil {
			t.Errorf("future=%t: stale/future frame accepted after slow read", future)
		}
	}
}

func TestCR05DelayedUnchangedFrameUsesCurrentFreshness(t *testing.T) {
	w, s, now := watcherFixture()
	first := w.Step(t.Context())
	if first.State != "live" {
		t.Fatal("fixture did not attach")
	}
	w.Reader = delayedFrameReader(func(context.Context) (Snapshot, error) {
		*now = now.Add(11 * time.Second)
		return s.snapshot, nil
	})
	u := w.Step(t.Context())
	if u.State != "stale" || u.LastUpdateAge == nil || *u.LastUpdateAge != 11*time.Second || w.nominalDeadline != first.Deadline {
		t.Error("slow unchanged read hid staleness or reset countdown")
	}
}

func TestCR05SlowMissingReadsDoNotExtendStartupOrRecovery(t *testing.T) {
	t.Run("startup", func(t *testing.T) {
		w, _, now := watcherFixture()
		start := *now
		w.Reader = delayedFrameReader(func(context.Context) (Snapshot, error) {
			*now = now.Add(30 * time.Second)
			return Snapshot{}, ErrMissing
		})
		if u := w.Step(t.Context()); !u.Done || u.State != "unavailable" || !w.started.Equal(start) {
			t.Error("slow read extended original startup deadline")
		}
	})
	t.Run("recovery", func(t *testing.T) {
		w, s, now := watcherFixture()
		if w.Step(t.Context()).State != "live" {
			t.Fatal("fixture did not attach")
		}
		s.readErr = ErrUnavailable
		if w.Step(t.Context()).State != "stale" {
			t.Fatal("fixture did not enter bounded recovery")
		}
		deadline := w.recoverUntil
		w.Reader = delayedFrameReader(func(context.Context) (Snapshot, error) {
			*now = now.Add(16 * time.Second)
			return Snapshot{}, ErrUnavailable
		})
		if u := w.Step(t.Context()); !u.Done || !w.recoverUntil.Equal(deadline) {
			t.Error("slow read extended established recovery deadline")
		}
	})
}
