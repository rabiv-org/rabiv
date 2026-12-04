package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

type liveControl struct {
	Control
	mu                         sync.Mutex
	jobs                       []RegisteredJob
	captureTime, discoveryTime time.Duration
	evaluationTime             time.Duration
	evaluationError            error
	active, maxActive          int
	evaluations                int
	ready, stopped             chan struct{}
	stop                       sync.Once
	runtimeWhileBusy           bool
}

func (c *liveControl) Execute(ctx context.Context, q Request, notify func(Reply)) (Reply, error) {
	switch q.Operation {
	case StartCapture:
		close(c.ready)
		notify(Reply{State: "READY"})
		select {
		case <-time.After(c.captureTime):
		case <-c.stopped:
		case <-ctx.Done():
			return Reply{}, ctx.Err()
		}
		ref := artifact.ObjectReference{ID: "capture", Digest: acquire.Hash([]byte("capture"))}
		return Reply{State: "COMPLETED", Reference: &ref}, nil
	case Discover:
		select {
		case <-time.After(c.discoveryTime):
			return Reply{State: "COMPLETED", Jobs: c.jobs}, nil
		case <-ctx.Done():
			return Reply{}, ctx.Err()
		}
	case EvaluateCheckpoint:
		c.mu.Lock()
		c.active++
		c.evaluations++
		c.maxActive = max(c.maxActive, c.active)
		c.mu.Unlock()
		defer func() { c.mu.Lock(); c.active--; c.mu.Unlock() }()
		select {
		case <-time.After(c.evaluationTime):
			return Reply{State: "COMPLETED", Code: "NOT_READY"}, c.evaluationError
		case <-ctx.Done():
			return Reply{}, ctx.Err()
		}
	case Cancel:
		c.stop.Do(func() { close(c.stopped) })
		return Reply{State: "COMPLETED"}, nil
	case ProcessCapture:
		c.mu.Lock()
		c.runtimeWhileBusy = c.active != 0
		c.mu.Unlock()
	}
	return c.Control.Execute(ctx, q, notify)
}

func liveEngine(t *testing.T, seconds int) (Engine, *liveControl) {
	t.Helper()
	e, control, _ := engineFixture(t)
	e.Config.Capture.DurationSeconds = seconds
	e.Config.Capture.CheckpointSeconds = 5
	c := &liveControl{Control: control, jobs: []RegisteredJob{control.job}, captureTime: time.Duration(seconds) * time.Second, ready: make(chan struct{}), stopped: make(chan struct{})}
	e.Control = c
	return e, c
}

func TestCheckpointIntervalHasFiniteSessionBudget(t *testing.T) {
	for _, tc := range []struct {
		duration, configured, want int
	}{{180, 0, 0}, {180, 1, 8}, {60, 1, 5}, {720, 2, 30}, {3600, 200, 200}} {
		c := CaptureConfig{DurationSeconds: tc.duration, CheckpointSeconds: tc.configured}
		if got := c.CheckpointInterval(); got != time.Duration(tc.want)*time.Second {
			t.Fatalf("%+v interval=%v want=%ds", tc, got, tc.want)
		}
		if tc.want > 0 && tc.duration/tc.want > MaxSessionCheckpoints {
			t.Fatal("configured interval exceeds session checkpoint bound")
		}
	}
	c := testConfig()
	c.Capture.CheckpointSeconds = 3601
	if c.Validate() == nil {
		t.Fatal("accepted unbounded interval conversion")
	}
	q := Request{Version: ControlVersion, ID: "request", Operation: EvaluateCheckpoint, Session: "session"}
	if q.Validate() != nil {
		t.Fatal("fixed checkpoint operation rejected")
	}
	q.Target = "arbitrary-reference"
	if q.Validate() == nil {
		t.Fatal("checkpoint operation accepted caller-supplied reference")
	}
}

func TestSlowDiscoveryDoesNotBlockCaptureCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, c := liveEngine(t, 60)
		c.discoveryTime = time.Hour
		ctx, cancel := context.WithCancel(context.Background())
		go func() { <-c.ready; time.Sleep(2 * time.Second); cancel() }()
		start := time.Now()
		s, ref, err := e.Run(ctx)
		if !errors.Is(err, ErrSession) || !s.Interrupted || s.CaptureRef == nil || ref.ID != "summary" || time.Since(start) > 3*time.Second {
			t.Fatalf("discovery blocked capture cleanup: elapsed=%v summary=%+v err=%v", time.Since(start), s, err)
		}
	})
}

func TestSlowCheckpointCoalescesAndDrainsBeforeFinalRuntime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, c := liveEngine(t, 180)
		c.evaluationTime = 18 * time.Second
		s, _, _ := e.Run(context.Background())
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.maxActive != 1 || c.active != 0 || c.runtimeWhileBusy || c.evaluations > 7 || s.Provisional.Coalesced == 0 || s.Provisional.Requested > e.Config.Capture.DurationSeconds/5 {
			t.Fatalf("unbounded or undrained evaluation: calls=%d active=%d max=%d runtimeBusy=%v stats=%+v", c.evaluations, c.active, c.maxActive, c.runtimeWhileBusy, s.Provisional)
		}
		if len(s.Jobs) != 1 || s.Jobs[0].State != "ASSESSED" {
			t.Fatalf("slow checkpoint displaced final report: %+v", s)
		}
	})
}

func TestProvisionalFailurePreservesIndependentFinalAssessment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, c := liveEngine(t, 180)
		c.evaluationError = errors.New("provisional processing failed")
		s, ref, err := e.Run(context.Background())
		if !errors.Is(err, ErrSession) || ref.ID != "summary" || s.Provisional.Failed == 0 || len(s.Jobs) != 1 || s.Jobs[0].Status != verify.NoViolationObserved || len(s.Jobs[0].Codes) != 0 {
			t.Fatalf("provisional failure changed independent final semantics: %+v %v", s, err)
		}
	})
}

type concurrentReports struct {
	*sessionReports
	jobs map[string]JobReport
}

func (r concurrentReports) Read(_ context.Context, ref artifact.ObjectReference) (JobReport, error) {
	return r.jobs[ref.ID], nil
}

type concurrentControl struct{ *liveControl }

func (c concurrentControl) Execute(ctx context.Context, q Request, notify func(Reply)) (Reply, error) {
	if q.Operation == Assess {
		return Reply{State: "COMPLETED", Reference: &artifact.ObjectReference{ID: "assessment-" + q.Job, Digest: acquire.Hash([]byte(q.Job))}}, nil
	}
	return c.liveControl.Execute(ctx, q, notify)
}

func TestConcurrentJobsKeepIndependentIdentityReportsAndStatuses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, c := liveEngine(t, 10)
		e.Config.Capture.CheckpointSeconds = 0
		base := e.Reports.(*sessionReports)
		r := concurrentReports{sessionReports: base, jobs: map[string]JobReport{}}
		statuses := []verify.Status{verify.NoViolationObserved, verify.Violation, verify.AssessmentError}
		for i, handle := range []string{"normal", "runtime", "static"} {
			j := c.jobs[0]
			j.Handle = handle
			j.Metadata.Build.Identity.JobID = string(rune('1' + i))
			j.Metadata.Build.PipelineID = string(rune('7' + i))
			c.jobs = append(c.jobs, j)
			a := base.report.Assessment
			a.Build, a.Status = j.Metadata.Build, statuses[i]
			report, err := NewJobReport(e.ConfigDigest, j.Metadata, a, nil)
			if err != nil {
				t.Fatal(err)
			}
			r.jobs["assessment-"+handle] = report
		}
		c.jobs = c.jobs[1:]
		e.Reports, e.Control = r, concurrentControl{c}
		s, _, err := e.Run(context.Background())
		if !errors.Is(err, ErrSession) || len(s.Jobs) != 3 {
			t.Fatalf("missing independently failed job: %+v %v", s, err)
		}
		for i, row := range s.Jobs {
			if row.JobID != c.jobs[i].Metadata.Build.Identity.JobID || row.Status != statuses[i] || row.Report == nil || row.Report.ID != "assessment-"+c.jobs[i].Handle || row.State != "ASSESSED" || slices.Contains(row.Codes, "REPORT_BINDING_FAILED") {
				t.Fatalf("cross-job report or assessment: %+v", row)
			}
		}
	})
}

func checkpointReportFixture(t *testing.T, e Engine, j RegisteredJob, sequence int) verify.RuntimeCheckpointResult {
	t.Helper()
	now := time.Date(2026, 11, 30, 1, 0, 0, 0, time.UTC)
	id := "checkpoint-" + strconv.Itoa(sequence)
	ref := artifact.ObjectReference{ID: id, Digest: acquire.Hash([]byte(id))}
	limits := []string{"PROVISIONAL_RUNTIME_ONLY", "ACCUMULATED_SNAPSHOT_NOT_COMPLETE_JOB", "COVERAGE_AND_PRODUCER_AUTHENTICITY_NOT_ESTABLISHED", "FILE_INTENT_AND_TCP_ATTEMPT_NOT_COMPLETED_EFFECTS"}
	a := verify.RuntimeAlert{Provisional: true, SessionID: "session", CheckpointID: id, Sequence: sequence, Handle: j.Handle, Build: j.Metadata.Build.Identity, HostID: "host", BootID: "boot", PolicyDigest: e.PolicyDigest, ConfigDigest: e.ConfigDigest, CaptureRef: ref, RuntimeRef: ref, EventDigest: acquire.Hash([]byte("event")), ScopeID: "scope", RuleID: "deny", RuleType: policy.ProcessDeny, Kind: correlate.ProcessExec, At: now, Value: "/bin/forbidden", Limitations: limits}
	// Construct the documented stable identity independently of checkpoint refs.
	key := struct {
		Session, Host, Boot string
		Build               build.Identity
		Policy, Config      artifact.Digest
		Index               int
		Event               artifact.Digest
		Rule                string
	}{a.SessionID, a.HostID, a.BootID, a.Build, a.PolicyDigest, a.ConfigDigest, a.EventIndex, a.EventDigest, a.RuleID}
	b, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	a.ID = "alert-" + acquire.Hash(b).Value
	r := verify.RuntimeCheckpointResult{Prefix: verify.RuntimePrefix{Count: 1, Digest: acquire.Hash([]byte("prefix"))}, Version: "runtime-checkpoint-result/v1", SessionID: "session", CheckpointID: id, Sequence: sequence, ConfigDigest: e.ConfigDigest, PolicyDigest: e.PolicyDigest, CaptureRef: ref, RuntimeRef: ref, Window: evidence.ObservationWindow{From: now.Add(-time.Minute), Until: now}, RecordedAt: now, Jobs: []verify.CheckpointJobResult{{Handle: j.Handle, State: "VIOLATION_PROVISIONAL", Reasons: []string{}}}, Alerts: []verify.RuntimeAlert{a}, Limitations: limits}
	if err := verify.ValidateCheckpointResult(r); err != nil {
		t.Fatal("invalid checkpoint fixture", err)
	}
	return r
}

func TestCheckpointAdmissionChecksWholeBindingBeforeDeduplicatedEmission(t *testing.T) {
	e, c, _ := engineFixture(t)
	s := sessionState{summary: Summary{SessionID: "session"}, jobs: map[string]RegisteredJob{c.job.Handle: c.job}, live: &sessionActivities{alerts: map[string]bool{}}}
	var events []Event
	e.Notify = func(event Event) { events = append(events, event) }
	for _, sequence := range []int{1, 2} {
		r := checkpointReportFixture(t, e, c.job, sequence)
		ref := artifact.ObjectReference{ID: r.CheckpointID, Digest: acquire.Hash([]byte("report"))}
		e.acceptCheckpoint(&s, checkpointCompletion{reply: Reply{State: "COMPLETED", Reference: &ref}, report: r})
	}
	if len(events) != 1 || events[0].Kind != "EARLY_ALERT" || events[0].Alert == nil || s.summary.Provisional.Completed != 2 || s.summary.Provisional.Alerts != 1 || !s.summary.ProvisionalAlerts {
		t.Fatalf("repeat finding emitted or lost: events=%+v stats=%+v", events, s.summary.Provisional)
	}
	r := checkpointReportFixture(t, e, c.job, 3)
	r.Jobs = append(r.Jobs, verify.CheckpointJobResult{Handle: "foreign", State: "PROVISIONAL", Reasons: []string{}})
	ref := artifact.ObjectReference{ID: r.CheckpointID, Digest: acquire.Hash([]byte("report"))}
	e.acceptCheckpoint(&s, checkpointCompletion{reply: Reply{State: "COMPLETED", Reference: &ref}, report: r})
	if len(events) != 1 || s.summary.Provisional.Completed != 2 || s.summary.Provisional.Failed != 1 || len(s.summary.Provisional.Reports) != 2 {
		t.Fatal("partially admitted a checkpoint with a later foreign binding")
	}
}

func TestCheckpointOperationalFailuresDoNotClaimCompleteSession(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stats ProvisionalSummary
		want  bool
	}{
		{"disabled", ProvisionalSummary{}, true},
		{"budget", ProvisionalSummary{Enabled: true, Skipped: 3, Coalesced: 2, Capture: &collect.CheckpointStats{Exhausted: true}}, true},
		{"evaluation failure", ProvisionalSummary{Enabled: true, Failed: 1}, false},
		{"capture publisher failure", ProvisionalSummary{Enabled: true, Capture: &collect.CheckpointStats{Failed: 1}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Summary{Provisional: tc.stats, Jobs: []JobSummary{{State: "ASSESSED", Status: verify.Violation}}}
			if s.complete() != tc.want || s.Jobs[0].Status != verify.Violation {
				t.Fatalf("provisional failure/limitation changed final finding or completion: %+v", s)
			}
		})
	}
}

type boundaryDiscoveryControl struct {
	*liveControl
	delay    time.Duration
	fail     bool
	calls    int
	canceled bool
}

func (c *boundaryDiscoveryControl) Execute(
	ctx context.Context,
	q Request,
	notify func(Reply),
) (Reply, error) {
	if q.Operation != Discover {
		return c.liveControl.Execute(ctx, q, notify)
	}

	c.calls++

	if c.calls == 1 {
		select {
		case <-time.After(c.delay):
			if c.fail {
				return Reply{
					State: "FAILED",
					Code:  "DISCOVERY_FAILED",
				}, nil
			}

		case <-ctx.Done():
			c.canceled = true
			return Reply{
				State: "FAILED",
				Code:  "DISCOVERY_FAILED",
			}, ctx.Err()
		}
	}

	return Reply{
		State: "COMPLETED",
		Jobs:  c.jobs,
	}, nil
}

func TestDiscoveryAtCaptureBoundary(t *testing.T) {
	for _, tc := range []struct {
		name       string
		delay      time.Duration
		fail       bool
		incomplete bool
		canceled   bool
	}{
		{
			"normal completion",
			2 * time.Second,
			false, false, false,
		},
		{
			"real discovery failure",
			2 * time.Second,
			true, true, false,
		},
		{
			"stalled discovery",
			time.Hour,
			false, true, true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, live := liveEngine(t, 1)
				e.Config.Capture.CheckpointSeconds = 0
				e.Config.Limits.FinalizationSeconds = 300

				c := &boundaryDiscoveryControl{
					liveControl: live,
					delay:       tc.delay,
					fail:        tc.fail,
				}
				e.Control = c

				s, _, err := e.Run(context.Background())

				if s.DiscoveryIncomplete != tc.incomplete ||
					c.canceled != tc.canceled ||
					(err != nil) != tc.incomplete {
					t.Fatalf(
						"incomplete=%v canceled=%v err=%v",
						s.DiscoveryIncomplete,
						c.canceled,
						err,
					)
				}

				if len(s.Jobs) != 1 ||
					s.Jobs[0].State != "ASSESSED" {
					t.Fatalf("final assessment lost: %+v", s)
				}
			})
		})
	}
}
