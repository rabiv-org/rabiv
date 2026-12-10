package terminal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/color"
	"io"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/charmbracelet/colorprofile"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

func liveFixture() presentation.Snapshot {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := at.Add(180 * time.Second)
	duration := 180
	ready := true
	return presentation.Snapshot{Version: presentation.Version, Phase: "CAPTURING", Capture: &presentation.Capture{NominalStart: &at, NominalEnd: &end, DurationSeconds: &duration, Ready: &ready, Outcome: "PENDING"}, Jobs: presentation.Jobs{Rows: []presentation.Job{{ID: "21", Name: "normal", CIStatus: "running", Binding: "MATCHED", State: "ADMITTED"}}, Admitted: 1}}
}

func TestCaptureCountdownAndActualOutcomes(t *testing.T) {
	r := Renderer{Width: 80}
	s := liveFixture()
	text := r.Live(s, 103*time.Second, "")
	if strings.Count(text, "00:01:43") != 1 || strings.Contains(text, "%") || strings.Contains(text, "\x1b") || !strings.Contains(text, "Estimated time remaining") {
		t.Fatalf("invalid capture display: %q", text)
	}
	text = r.Live(s, 0, "")
	if !strings.Contains(text, "Finishing capture") || strings.Contains(text, "Capture completed") {
		t.Fatal("timer fabricated completion")
	}
	s.Capture.Outcome = "FAILED"
	s.Phase = "PROCESSING_RUNTIME"
	text = r.Live(s, 0, "")
	if !strings.Contains(text, "Processing runtime evidence") || !strings.Contains(text, "did not complete successfully") || strings.Contains(text, "Capture completed") {
		t.Fatal("failed capture hidden")
	}
	s.Capture.Outcome = "SUCCEEDED"
	s.Phase = "CAPTURING"
	text = r.Live(s, 100*time.Second, "")
	if strings.Contains(text, "Estimated time remaining") || strings.Count(text, "Capture completed") != 1 {
		t.Fatal("success ACK left countdown running")
	}
	s.Jobs.Omitted = 1
	s.Jobs.Admitted = 2
	s.DiscoveryIncomplete = true
	s.Limits.DisplayTruncated = 1
	text = r.Live(s, 0, "")
	for _, want := range []string{"job rows omitted", "Discovery incomplete", "display entries shortened"} {
		if !strings.Contains(text, want) {
			t.Fatal("hidden limitation", want)
		}
	}
}

type shortOutput struct{}

func (shortOutput) Write(b []byte) (int, error) { return len(b) / 2, nil }

func TestViewerOutputFailureCancelsOnlyItsLocalContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &trackedOutput{Writer: shortOutput{}, cancel: cancel}
	if _, err := w.Write([]byte("output")); !errors.Is(err, io.ErrShortWrite) || !errors.Is(w.Error(), io.ErrShortWrite) || ctx.Err() == nil {
		t.Fatal("short output silently accepted")
	}
	if t.Context().Err() != nil {
		t.Fatal("viewer output canceled parent")
	}
}

func TestSummaryCompletionAndEmptyHistoryAreNotVerdicts(t *testing.T) {
	r := Renderer{}
	s := monitor.Summary{SessionID: "session", StartedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Jobs: []monitor.JobSummary{{JobID: "21", State: "ASSESSED", Status: verify.Violation}}}
	s.FinishedAt = s.StartedAt.Add(time.Minute)
	text := r.Summary(s)
	if !strings.Contains(text, "Completed") || !strings.Contains(text, "Violation") || strings.Contains(text, "Approved") {
		t.Fatal("completion/verdict conflated")
	}
	s.Jobs[0].State = "INCOMPLETE"
	if text = r.Summary(s); !strings.Contains(text, "Not assessed") || !strings.Contains(text, "Incomplete") {
		t.Fatal("unassessed row promoted")
	}
	if text = r.History(presentation.History{}); !strings.Contains(text, "No committed sessions") {
		t.Fatal("empty history")
	}
	if text = r.History(presentation.History{Partial: true, Unavailable: 1}); strings.Contains(text, "No committed sessions") || !strings.Contains(text, "incomplete") {
		t.Fatal("unavailable history shown as empty")
	}
}

func TestJobFindingsPrioritiesOmissionsAndNestedStatus(t *testing.T) {
	r := monitor.JobReport{Status: verify.AssessmentError, Job: structJob(), OperationCodes: []string{"WORKER_FAILED"}, Assessment: verify.Assessment{Status: verify.NoViolationObserved, Runtime: verify.RuntimeSummary{Coverage: "UNKNOWN"}}}
	for i := 0; i < 2; i++ {
		rule := verify.RuleResult{ID: fmt.Sprint("rule", i), Type: policy.ProcessDeny, Applicable: true, Status: verify.NoViolationObserved}
		if i == 1 {
			rule.Status = verify.Violation
		}
		for n := 0; n < 7; n++ {
			rule.Findings = append(rule.Findings, verify.Finding{Value: fmt.Sprintf("event%d-%d", i, n)})
		}
		r.Assessment.Rules = append(r.Assessment.Rules, rule)
	}
	r.Assessment.Rules[1].Omitted = 3
	text := (Renderer{}).Job(r)
	if strings.Index(text, "rule1 ·") > strings.Index(text, "rule0 ·") || strings.Count(text, "event") != 10 || !strings.Contains(text, "4 additional stored findings") || !strings.Contains(text, "3 findings omitted from stored evidence") || !strings.Contains(text, "Core assessment: No violation observed") || !strings.Contains(text, "Runtime coverage: UNKNOWN") {
		t.Fatalf("incorrect findings or limits: %s", text)
	}
}

func structJob() acquire.DiscoveredJob {
	return acquire.DiscoveredJob{Build: build.Context{Identity: build.Identity{JobID: "21"}}, Name: "normal", Status: "success"}
}

func TestStyledOutputSanitizesNestedFindingValues(t *testing.T) {
	r := monitor.JobReport{Job: structJob(), Status: verify.Violation, Assessment: verify.Assessment{Status: verify.Violation, Rules: []verify.RuleResult{{ID: "rule", Applicable: true, Status: verify.Violation, Findings: []verify.Finding{{Subject: "artifact\x1b[31m", Actual: &artifact.Digest{Algorithm: "sha256\x1b]52;c;payload\a", Value: "hash\u202espoof\nline"}}}}}}}
	text := (Renderer{}).Job(r)
	if strings.ContainsAny(text, "\x1b\a\u202e") || strings.Contains(text, "payload") {
		t.Fatalf("terminal injection survived: %q", text)
	}
}

func TestStyledReasonsAndOmissionsRemainExplicit(t *testing.T) {
	a := verify.Assessment{Runtime: verify.RuntimeSummary{Coverage: "UNKNOWN"}, Limitations: make([]string, 17), Problems: make([]verify.Problem, 18)}
	output := (Renderer{}).Job(monitor.JobReport{Job: structJob(), Assessment: a, OperationCodes: []string{"FETCH_FAILED"}})
	for _, expected := range []string{"Artifact acquisition failed", "2 more stored problems", "1 more stored limitations"} {
		if !strings.Contains(output, expected) {
			t.Fatalf("missing %q: %s", expected, output)
		}
	}
	output = codes(append(make([]string, 16), "UNKNOWN_CODE"))
	if !strings.Contains(output, "1 more stored codes") {
		t.Fatal("undisclosed reason-code omission", output)
	}
	if got := codes([]string{"UNRESOLVED_RUNTIME_CANDIDATE", "new\x1b[31m-code"}); !strings.Contains(got, "Attribution unresolved") || strings.Contains(got, "\x1b") || !strings.Contains(got, "new-code") {
		t.Fatal("incorrect known mapping or unsafe fallback", got)
	}
}

type deniedService struct{}

func (deniedService) Query(context.Context) (presentation.ServiceState, error) {
	return presentation.ServiceState{}, presentation.ErrUnavailable
}

func TestJSONWatchFailuresNeverWriteTextOnStdoutAndDetachIsReadOnly(t *testing.T) {
	var out, diagnostics bytes.Buffer
	w := &presentation.Watcher{Service: deniedService{}}
	if err := Watch(context.Background(), w, &out, &diagnostics, Renderer{}, false, true, nil, colorprofile.NoTTY); !errors.Is(err, presentation.ErrUnavailable) || out.Len() != 0 {
		t.Fatal("JSON error polluted stdout", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Watch(ctx, w, &out, &diagnostics, Renderer{}, false, true, nil, colorprofile.NoTTY); err != nil || out.Len() != 0 || !strings.Contains(diagnostics.String(), "monitoring was not stopped") {
		t.Fatal("detach contract", err)
	}
}

func TestInlineResizeAndBackgroundPreserveMonochromeContent(t *testing.T) {
	s := liveFixture()
	m := watchModel{renderer: Renderer{Width: 80}, update: presentation.Update{State: "live", Snapshot: &s}, now: time.Now()}
	model, _ := m.Update(tea.WindowSizeMsg{Width: 32, Height: 20})
	m = model.(watchModel)
	model, _ = m.Update(tea.BackgroundColorMsg{Color: color.Black})
	m = model.(watchModel)
	view := m.View().Content
	if m.renderer.Width != 32 || m.renderer.Height != 20 || !m.renderer.Dark || strings.Contains(view, "\x1b") || !strings.Contains(view, "21\n  normal\n  CI: Running") {
		t.Fatalf("resize/theme changed or lost monochrome content: %q", view)
	}
}

func TestRedirectedStyledCoalescesHeartbeatAndCountdownOnlyUpdates(t *testing.T) {
	s := liveFixture()
	d := streamDisplay{}
	u := presentation.Update{Snapshot: &s, State: "live", Remaining: time.Minute}
	var out bytes.Buffer
	if err := d.write(&out, Renderer{}, u, false); err != nil {
		t.Fatal(err)
	}
	n := out.Len()
	u.Remaining = 30 * time.Second
	if err := d.write(&out, Renderer{}, u, false); err != nil || out.Len() != n {
		t.Fatal("countdown generated redirected output", err)
	}
	s.Capture.Outcome = "SUCCEEDED"
	if err := d.write(&out, Renderer{}, u, false); err != nil || out.Len() == n || !strings.Contains(out.String(), "Capture completed") {
		t.Fatal("actual terminal ACK was coalesced away", err)
	}
}

func TestReadyGuidanceOnlyDuringRemainingPendingCapture(t *testing.T) {
	for _, tc := range []struct {
		phase, outcome string
		remaining      time.Duration
		want           bool
	}{
		{"CAPTURING", "PENDING", time.Minute, true},
		{"CAPTURING", "PENDING", 0, false},
		{"CAPTURING", "SUCCEEDED", time.Minute, false},
		{"CAPTURING", "FAILED", time.Minute, false},
		{"CAPTURING", "UNCONFIRMED", time.Minute, false},
		{"CAPTURING", "INTERRUPTED", time.Minute, false},
		{"DRAINING", "SUCCEEDED", time.Minute, false},
		{"ASSESSING", "PENDING", time.Minute, false},
	} {
		t.Run(tc.phase+"/"+tc.outcome+"/"+tc.remaining.String(), func(t *testing.T) {
			s := liveFixture()
			s.Jobs = presentation.Jobs{}
			s.Phase, s.Capture.Outcome = tc.phase, tc.outcome
			view := (Renderer{}).Live(s, tc.remaining, "")
			if strings.Contains(view, "Start the intended CI jobs now") != tc.want {
				t.Fatalf("incorrect readiness guidance: %s", view)
			}
		})
	}
}

func TestRedirectedStyledShowsZeroBeforeACKExactlyOnce(t *testing.T) {
	s := liveFixture()
	d := streamDisplay{}
	u := presentation.Update{Snapshot: &s, State: "live", Remaining: time.Second}
	var out bytes.Buffer
	if err := d.write(&out, Renderer{}, u, false); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	u.Remaining = 0
	if err := d.write(&out, Renderer{}, u, false); err != nil || !strings.Contains(out.String(), "Finishing capture") || strings.Count(out.String(), "00:00:00") != 1 || strings.Contains(out.String(), "Capture completed") {
		t.Fatalf("zero-before-ACK transition missing or fabricated: %v %q", err, out.String())
	}
	n := out.Len()
	if err := d.write(&out, Renderer{}, u, false); err != nil || out.Len() != n {
		t.Fatal("zero countdown repeated", err)
	}
}

func TestRedirectedStyledResumesSameRevisionAfterStale(t *testing.T) {
	s := liveFixture()
	d := streamDisplay{}
	live := presentation.Update{Snapshot: &s, State: "live", Remaining: time.Minute}
	var out bytes.Buffer
	if err := d.write(&out, Renderer{}, live, false); err != nil {
		t.Fatal(err)
	}
	if err := d.write(&out, Renderer{}, presentation.Update{State: "stale", Notice: "Waiting for this session's committed summary"}, false); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := d.write(&out, Renderer{}, live, false); err != nil || !strings.Contains(out.String(), "Capturing") {
		t.Fatalf("stale-to-live transition suppressed: %v %q", err, out.String())
	}
	n := out.Len()
	live.Remaining -= time.Second
	if err := d.write(&out, Renderer{}, live, false); err != nil || out.Len() != n {
		t.Fatal("resumed live output repeated countdown", err)
	}
}

type staleSource struct{ snapshot presentation.Snapshot }

func (s staleSource) Query(context.Context) (presentation.ServiceState, error) {
	return presentation.ServiceState{LoadState: "loaded", ActiveState: "active", MainPID: 42, InvocationID: s.snapshot.InvocationID, BootID: s.snapshot.BootID, ControlGroup: "/system.slice/rabiv-monitor.service"}, nil
}
func (s staleSource) Read(context.Context) (presentation.Snapshot, error) { return s.snapshot, nil }
func (staleSource) Summary(context.Context, string, *artifact.ObjectReference) (presentation.SummaryRecord, error) {
	return presentation.SummaryRecord{}, presentation.ErrMissing
}

func TestStaleViewReportsFreshnessAndUncertaintyWithoutDuplicateHeading(t *testing.T) {
	s := liveFixture()
	now := *s.Capture.NominalStart
	publishedAt := now
	sequence := uint64(1)
	s.Identity = presentation.Identity{SessionID: "session", InvocationID: strings.Repeat("a", 32), BootID: "boot"}
	s.Origin, s.Sequence, s.UpdatedAt = "published", &sequence, &publishedAt
	source := staleSource{snapshot: s}
	w := &presentation.Watcher{Service: source, Reader: source, Reports: source, Now: func() time.Time { return now }}
	if u := w.Step(t.Context()); u.State != "live" {
		t.Fatalf("fixture did not attach: %+v", u)
	}
	now = now.Add(12 * time.Second)
	u := w.Step(t.Context())
	if u.State != "stale" || u.Done {
		t.Fatalf("fixture not stale: %+v", u)
	}
	view := (watchModel{update: u}).View().Content
	if strings.Count(view, "Live updates unavailable") != 1 || !strings.Contains(view, "12 seconds ago") || !strings.Contains(view, "Monitoring may still be running") || !strings.Contains(view, "committed summary") {
		t.Fatalf("incorrect stale display: %q", view)
	}
}

func TestStaleViewDoesNotInventAgeAndRedirectedOutputDoesNotTick(t *testing.T) {
	u := presentation.Update{State: "stale", Notice: "Waiting for this session's committed summary."}
	view := stateText(u)
	if !strings.Contains(view, "Last received update: unavailable") || strings.Contains(view, "seconds ago") || !strings.Contains(view, "Monitoring may still be running") {
		t.Fatalf("unknown freshness invented: %q", view)
	}
	age := 12 * time.Second
	u.LastUpdateAge = &age
	d := streamDisplay{}
	var out bytes.Buffer
	if err := d.write(&out, Renderer{}, u, false); err != nil || !strings.Contains(out.String(), "12 seconds ago") {
		t.Fatal("missing initial stale diagnostic", err)
	}
	n := out.Len()
	age += time.Second
	if err := d.write(&out, Renderer{}, u, false); err != nil || out.Len() != n {
		t.Fatal("stale freshness produced per-second redirected output", err)
	}
}
