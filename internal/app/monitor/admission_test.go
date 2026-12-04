package monitor

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

// A rejected new job shares discovery pages with admitted jobs whose Runner
// binding and terminal metadata still need refreshing. Reports are usable only
// after the engine fetches those jobs and processes their independent runtime.
type admissionControl struct {
	*liveControl
	started      time.Time
	denied       RegisteredJob
	checkpoint   verify.RuntimeCheckpointResult
	pages        [2]int
	fetched      map[string]bool
	runtimeReady bool
	alertSent    bool
}

func (c *admissionControl) metadata(job RegisteredJob) RegisteredJob {
	if time.Since(c.started) < 2*time.Second {
		job.Binding, job.Metadata.Status = "UNRESOLVED_RUNNER", "manual"
		job.Metadata.RunnerID, job.Metadata.RunnerSystemID = "", ""
		return job
	}
	start := c.started.Add(2 * time.Second)
	job.Binding, job.Metadata.Status, job.Metadata.StartedAt = "MATCHED", "running", &start
	if time.Since(c.started) >= 30*time.Second {
		end := c.started.Add(30 * time.Second)
		job.Metadata.Status, job.Metadata.FinishedAt = "success", &end
	}
	return job
}

func (c *admissionControl) Execute(ctx context.Context, q Request, notify func(Reply)) (Reply, error) {
	if q.Operation == StartCapture {
		return c.liveControl.Execute(ctx, q, notify)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch q.Operation {
	case Discover:
		c.pages[q.Page-1]++
		if q.Page == 1 {
			return Reply{State: "PARTIAL", Code: "RESOURCE_EXHAUSTED", NextPage: 2, Jobs: []RegisteredJob{c.metadata(c.jobs[0]), c.denied}}, nil
		}
		return Reply{State: "COMPLETED", Jobs: []RegisteredJob{c.metadata(c.jobs[1])}}, nil
	case EvaluateCheckpoint:
		if c.metadata(c.jobs[1]).Metadata.Status != "running" || c.alertSent {
			return Reply{State: "COMPLETED", Code: "UNCHANGED"}, nil
		}
		c.alertSent = true
		return Reply{State: "COMPLETED", Reference: &artifact.ObjectReference{ID: c.checkpoint.CheckpointID, Digest: acquire.Hash([]byte("checkpoint"))}}, nil
	case FetchJob:
		c.fetched[q.Job] = true
		return Reply{State: "COMPLETED"}, nil
	case ProcessCapture:
		c.runtimeReady = len(c.fetched) == len(c.jobs)
		if !c.runtimeReady {
			return Reply{State: "FAILED", Code: "RUNTIME_FAILED"}, nil
		}
		return Reply{State: "COMPLETED"}, nil
	case Assess:
		if !c.runtimeReady || !c.fetched[q.Job] {
			return Reply{State: "FAILED", Code: "INPUTS_UNAVAILABLE"}, nil
		}
		return Reply{State: "COMPLETED", Reference: &artifact.ObjectReference{ID: "assessment-" + q.Job, Digest: acquire.Hash([]byte(q.Job))}}, nil
	}
	return c.liveControl.Execute(ctx, q, notify)
}

type admissionReports struct {
	concurrentReports
	checkpoint verify.RuntimeCheckpointResult
}

func (r admissionReports) ReadCheckpoint(_ context.Context, ref artifact.ObjectReference) (verify.RuntimeCheckpointResult, error) {
	if ref.ID != r.checkpoint.CheckpointID {
		return verify.RuntimeCheckpointResult{}, ErrRequest
	}
	return r.checkpoint, nil
}

func TestAdmissionExhaustionPreservesAdmittedJobWorkflow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, live := liveEngine(t, 180)
		c := &admissionControl{liveControl: live, started: time.Now().UTC(), fetched: map[string]bool{}}
		base := live.jobs[0]
		base.Metadata.RunnerID, base.Metadata.RunnerSystemID = e.Config.GitLab.RunnerID, e.Config.GitLab.RunnerSystemID
		live.jobs = []RegisteredJob{base, base}
		live.jobs[0].Handle, live.jobs[1].Handle = "normal", "runtime"
		live.jobs[1].Metadata.Build.Identity.JobID = "22"
		c.denied = base
		c.denied.Handle, c.denied.Binding, c.denied.Metadata.Build.Identity.JobID = "", "RESOURCE_EXHAUSTED", "23"
		c.denied.Metadata.Status, c.denied.Metadata.RunnerID, c.denied.Metadata.RunnerSystemID = "manual", "", ""
		c.checkpoint = checkpointReportFixture(t, e, live.jobs[1], 1)
		c.checkpoint.Window.From, c.checkpoint.Window.Until = c.started, c.started.Add(5*time.Second)
		c.checkpoint.RecordedAt, c.checkpoint.Alerts[0].At = c.checkpoint.Window.Until, c.started.Add(3*time.Second)
		if err := verify.ValidateCheckpointResult(c.checkpoint); err != nil {
			t.Fatal("invalid running-job checkpoint fixture", err)
		}
		reports := admissionReports{concurrentReports: concurrentReports{sessionReports: e.Reports.(*sessionReports), jobs: map[string]JobReport{}}, checkpoint: c.checkpoint}
		for i, job := range live.jobs {
			start := c.started.Add(2 * time.Second)
			end := c.started.Add(30 * time.Second)
			job.Metadata.Status, job.Metadata.StartedAt, job.Metadata.FinishedAt = "success", &start, &end
			a := reports.report.Assessment
			a.Build = job.Metadata.Build
			if i == 1 {
				a.Status = verify.Violation
			}
			r, err := NewJobReport(e.ConfigDigest, job.Metadata, a, nil)
			if err != nil {
				t.Fatal(err)
			}
			reports.jobs["assessment-"+job.Handle] = r
		}
		var alerts []Event
		e.Notify = func(event Event) {
			if event.Kind == "EARLY_ALERT" {
				alerts = append(alerts, event)
			}
		}
		e.Control, e.Reports = c, reports
		s, ref, err := e.Run(context.Background())
		if !errors.Is(err, ErrSession) || ref.ID != "summary" || !s.DiscoveryIncomplete || len(s.Excluded) != 1 || s.Excluded[0].Reason != "RESOURCE_EXHAUSTED" || s.Excluded[0].Build != c.denied.Metadata.Build.Identity {
			t.Fatalf("admission failure was hidden or promoted into a complete session: %+v %v", s, err)
		}
		if c.pages[0] < 2 || c.pages[1] < 2 || len(alerts) != 1 || s.Provisional.Completed != 1 || alerts[0].JobID != "22" || !alerts[0].EmittedAt.Before(c.started.Add(30*time.Second)) {
			t.Fatalf("admission rejection stopped refresh/early findings: pages=%v alerts=%+v provisional=%+v", c.pages, alerts, s.Provisional)
		}
		if len(s.Jobs) != 2 || !c.runtimeReady || len(c.fetched) != 2 || s.CaptureRef == nil || len(s.Codes) != 0 {
			t.Fatalf("admitted inputs/finalization lost: %+v fetched=%v", s, c.fetched)
		}
		for i, status := range []verify.Status{verify.NoViolationObserved, verify.Violation} {
			row := s.Jobs[i]
			if row.State != "ASSESSED" || row.Status != status || row.Binding != "MATCHED" || len(row.Codes) != 0 || row.Report == nil || row.Report.ID != "assessment-"+live.jobs[i].Handle {
				t.Fatalf("independent assessment changed after partial admission: %+v", row)
			}
		}
	})
}

func TestAdmissionExhaustionPaginationKeepsOnlyValidContinuation(t *testing.T) {
	for _, tc := range []struct {
		name string
		code string
		next int
		want int
	}{
		{"next page", "RESOURCE_EXHAUSTED", 2, 2},
		{"last page", "RESOURCE_EXHAUSTED", 0, 0},
		{"replayed cursor", "RESOURCE_EXHAUSTED", 1, 0},
		{"negative cursor", "RESOURCE_EXHAUSTED", -1, 0},
		{"unbounded cursor", "RESOURCE_EXHAUSTED", 1001, 0},
		{"other partial failure", "DISCOVERY_FAILED", 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, control, _ := engineFixture(t)
			e.Config.Limits = e.Config.Limits.Defaults()
			s := sessionState{jobs: map[string]RegisteredJob{}}
			r := Reply{State: "PARTIAL", Code: tc.code, NextPage: tc.next, Jobs: []RegisteredJob{control.job}}
			if got := e.acceptDiscovery(&s, 1, r, nil); got != tc.want || !s.summary.DiscoveryIncomplete || s.jobs[control.job.Handle].Metadata.Build != control.job.Metadata.Build {
				t.Fatalf("partial page lost metadata, hid failure or accepted cursor: next=%d summary=%+v", got, s.summary)
			}
		})
	}
}

func TestDiscoveryOperationExhaustionStopsSynchronousPolling(t *testing.T) {
	e, live := liveEngine(t, 180)
	c := &checkpointFailureControl{liveControl: live, code: "RESOURCE_EXHAUSTED"}
	e.Control = c
	s := sessionState{jobs: map[string]RegisteredJob{}, live: &sessionActivities{}}
	e.poll(t.Context(), &s)
	e.poll(t.Context(), &s)
	if c.discoveries != 1 || !s.live.backgroundExhausted || !s.summary.DiscoveryIncomplete {
		t.Fatalf("operation reserve lost during post-capture polling: calls=%d summary=%+v", c.discoveries, s.summary)
	}
}

func TestDrainingPartialAdmissionDoesNotLaunchMoreBackgroundWork(t *testing.T) {
	e, control, _ := engineFixture(t)
	e.Config.Limits = e.Config.Limits.Defaults()
	stopped := false
	s := sessionState{jobs: map[string]RegisteredJob{}, live: &sessionActivities{page: 1, stopDiscovery: func() { stopped = true }}}
	r := operationCompletion{reply: Reply{State: "PARTIAL", Code: "RESOURCE_EXHAUSTED", NextPage: 2, Jobs: []RegisteredJob{control.job}}}
	e.finishDiscovery(t.Context(), &s, r, false)
	if !stopped || !s.summary.DiscoveryIncomplete || s.live.discovery != nil || s.live.backgroundExhausted || !slices.Contains(s.order, control.job.Handle) {
		t.Fatalf("terminal partial ACK lost or drain restarted background work: %+v", s)
	}
}
