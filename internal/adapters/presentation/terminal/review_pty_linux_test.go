package terminal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"golang.org/x/sys/unix"
)

type summaryPTYSource struct {
	ptySource
	record    presentation.SummaryRecord
	reference artifact.ObjectReference
	committed atomic.Bool
}

func (s *summaryPTYSource) Read(context.Context) (presentation.Snapshot, error) {
	f := s.snapshot
	if s.committed.Load() {
		seq := uint64(2)
		f.Sequence, f.Phase = &seq, "TERMINAL"
		f.Terminal = &presentation.Terminal{SummaryBinding: "pinned_reference", SummaryRef: &s.reference}
	}
	return f, nil
}

func (s *summaryPTYSource) Summary(_ context.Context, id string, ref *artifact.ObjectReference) (presentation.SummaryRecord, error) {
	if !s.committed.Load() {
		return presentation.SummaryRecord{}, presentation.ErrMissing
	}
	if id != s.record.Value.SessionID || ref == nil || *ref != s.reference {
		return presentation.SummaryRecord{}, presentation.ErrInvalid
	}
	return s.record, nil
}

func newSummaryPTYSource(t *testing.T, jobs int, incomplete bool) *summaryPTYSource {
	t.Helper()
	s := &summaryPTYSource{ptySource: ptySourceFixture()}
	at := *s.snapshot.UpdatedAt
	summary := monitor.Summary{Version: "session-report/v1", SessionID: "session", ConfigDigest: acquire.Hash(nil), PolicyDigest: acquire.Hash(nil), StartedAt: at, FinishedAt: at.Add(time.Second), DiscoveryIncomplete: incomplete, Provisional: monitor.ProvisionalSummary{Enabled: true, Completed: 1}}
	for i := range jobs {
		ref := artifact.ObjectReference{ID: fmt.Sprintf("assessment-%d", i), Digest: acquire.Hash(nil)}
		summary.Jobs = append(summary.Jobs, monitor.JobSummary{Handle: fmt.Sprintf("job-%d", i), JobID: fmt.Sprint(100000 + i), Binding: "MATCHED", State: "ASSESSED", Status: verify.NoViolationObserved, Report: &ref})
	}
	raw, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := monitor.DecodeSummary(raw); err != nil {
		t.Fatal("invalid committed fixture", err)
	}
	s.record = presentation.SummaryRecord{Value: summary, Bytes: raw, Pinned: true}
	s.reference = artifact.ObjectReference{ID: "summary-session", Digest: acquire.Hash(raw)}
	return s
}

// Record only the in-memory summary write attempt and its actual terminal mode.
// No terminal transcript or external terminal is created by this fixture.
type summaryTerminal struct {
	*os.File
	before   unix.Termios
	text     bytes.Buffer
	started  bool
	restored bool
	failure  string
}

func (w *summaryTerminal) Write(b []byte) (int, error) {
	if bytes.Contains(b, []byte("Session summary")) {
		w.started = true
		mode, err := unix.IoctlGetTermios(int(w.Fd()), unix.TCGETS)
		w.restored = err == nil && reflect.DeepEqual(*mode, w.before)
	}
	if w.started {
		w.text.Write(b)
		switch w.failure {
		case "short":
			return len(b) / 2, nil
		case "error":
			return 0, io.ErrClosedPipe
		}
	}
	return w.File.Write(b)
}

func startSummaryPTY(t *testing.T, p *watchPTY, source *summaryPTYSource, colored bool) *ptyRun {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	run := &ptyRun{done: make(chan struct{}), cancel: cancel}
	profile := colorprofile.ASCII
	if colored {
		profile = colorprofile.TrueColor
	}
	w := &presentation.Watcher{Service: source, Reader: source, Reports: source}
	go func() {
		defer close(run.done)
		run.err = Watch(ctx, w, p.writer, &run.diagnostics, Renderer{Width: 80, Height: 20, Color: colored}, true, false, p.slave, profile)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-run.done:
		case <-time.After(2 * time.Second):
			t.Error("summary viewer did not exit")
		}
	})
	return run
}

func TestCR01PTYPrintsCompleteSummaryOnceAfterRestoration(t *testing.T) {
	for _, tc := range []struct {
		jobs       int
		incomplete bool
	}{{1, false}, {128, false}, {1, true}} {
		t.Run(fmt.Sprintf("jobs=%d/incomplete=%t", tc.jobs, tc.incomplete), func(t *testing.T) {
			p := newWatchPTY(t)
			p.resize(t, 80, 20)
			out := &summaryTerminal{File: p.slave, before: p.before}
			p.writer = out
			source := newSummaryPTYSource(t, tc.jobs, tc.incomplete)
			run := startSummaryPTY(t, p, source, tc.jobs > 1)
			p.until(t, func() bool { return strings.Contains(p.output.String(), "Estimated time remaining") })
			source.committed.Store(true)
			p.until(t, run.finished)
			if run.err != nil || run.diagnostics.Len() != 0 || !out.started || !out.restored {
				t.Errorf("summary output/exit before terminal restoration: err=%v seen=%t restored=%t", run.err, out.started, out.restored)
			}
			plain := strings.ReplaceAll(ansi.Strip(out.text.String()), "\r\n", "\n")
			if strings.Count(plain, "Session summary") != 1 || strings.Contains(plain, "more jobs;") {
				t.Error("summary duplicated or final rows display-limited")
			}
			if tc.incomplete && !strings.Contains(plain, "Incomplete") {
				t.Error("incomplete committed summary presented as complete")
			}
			for _, row := range source.record.Value.Jobs {
				if !strings.Contains(plain, row.JobID+"  No violation observed") {
					t.Errorf("committed assessment row missing: %s", row.JobID)
					break
				}
			}
			p.restored(t)
		})
	}
}

func TestCR01PTYFinalSummaryWriteFailuresRemainFailures(t *testing.T) {
	for _, failure := range []string{"short", "error"} {
		t.Run(failure, func(t *testing.T) {
			p := newWatchPTY(t)
			out := &summaryTerminal{File: p.slave, before: p.before, failure: failure}
			p.writer = out
			source := newSummaryPTYSource(t, 1, false)
			run := startSummaryPTY(t, p, source, false)
			p.until(t, func() bool { return strings.Contains(p.output.String(), "Estimated time remaining") })
			source.committed.Store(true)
			p.until(t, run.finished)
			want := io.ErrShortWrite
			if failure == "error" {
				want = io.ErrClosedPipe
			}
			if !errors.Is(run.err, want) || !out.restored || run.diagnostics.Len() != 0 {
				t.Errorf("final write failure misclassified or precedes restoration: err=%v restored=%t", run.err, out.restored)
			}
			p.restored(t)
		})
	}
}

func TestCR02ReversedSummaryElapsedIsUnavailable(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := monitor.Summary{SessionID: "session", StartedAt: at, FinishedAt: at.Add(-time.Minute)}
	view := (Renderer{Width: 80}).Summary(s)
	if !strings.Contains(view, "Elapsed time unavailable") || strings.Contains(view, "-1m") || strings.Contains(view, "0s elapsed") {
		t.Error("clock reversal fabricated an elapsed duration")
	}
}
