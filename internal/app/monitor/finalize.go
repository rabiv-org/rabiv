package monitor

import (
	"context"
	"sync"
	"time"
)

func (e Engine) finalize(parent context.Context, s *sessionState) time.Time {
	grace := time.Duration(e.Config.Limits.FinalizationSeconds) * time.Second
	start := time.Now()
	deadline := start.Add(grace)
	ctx, cancel := context.WithDeadline(context.WithoutCancel(parent), deadline)
	defer cancel()
	preparation, stopPreparation := context.WithDeadline(ctx, start.Add(grace/3))
	e.phase(s, "DRAINING")
	clean := e.drainActivities(preparation, s, start.Add(grace/3))
	if clean && !s.summary.Interrupted {
		e.postCaptureDiscovery(preparation, s, grace/12)
	}
	stopPreparation()
	s.summary.Jobs = make([]JobSummary, len(s.order))
	for i, handle := range s.order {
		j := s.jobs[handle]
		s.summary.Jobs[i] = JobSummary{Handle: handle, JobID: j.Metadata.Build.Identity.JobID, Binding: j.Binding, State: "INCOMPLETE", Codes: []string{}}
	}
	if !clean {
		return deadline
	}
	// Absolute phase ends include terminal-ACK/cleanup time. A slow acquisition
	// cannot borrow the independently reserved runtime or assessment capacity.
	fetch, stopFetch := context.WithDeadline(ctx, start.Add(grace/3))
	e.phase(s, "ACQUIRING")
	e.parallel(fetch, len(s.order), func(ctx context.Context, i int) { e.fetchJob(ctx, s, i) })
	stopFetch()
	runtime, stopRuntime := context.WithDeadline(ctx, start.Add(grace/2))
	e.phase(s, "PROCESSING_RUNTIME")
	r, err := e.Control.Execute(runtime, Request{Operation: ProcessCapture, Session: s.summary.SessionID}, nil)
	stopRuntime()
	if err != nil || r.State != "COMPLETED" {
		s.summary.Codes = append(s.summary.Codes, "RUNTIME_FAILED")
	}
	// Static scanning cannot consume the deadline before independent runtime
	// processing. Both domains still feed the same final core assessment.
	static, stopStatic := context.WithDeadline(ctx, start.Add(grace*3/4))
	e.phase(s, "PROCESSING_STATIC")
	e.parallel(static, len(s.order), func(ctx context.Context, i int) { e.processJob(ctx, s, i) })
	stopStatic()
	report, cancelReports := context.WithDeadline(ctx, start.Add(grace*9/10))
	e.phase(s, "ASSESSING")
	e.parallel(report, len(s.order), func(ctx context.Context, i int) { e.assessJob(ctx, s, i) })
	cancelReports()
	for _, row := range s.summary.Jobs {
		e.observe(Observation{SessionID: s.summary.SessionID, Job: &ObservedJob{ID: row.JobID, Binding: row.Binding, State: row.State, Status: string(row.Status), Report: row.Report}})
		if row.State == "ASSESSED" {
			e.emit(Event{Kind: "JOB_FINAL", SessionID: s.summary.SessionID, JobID: row.JobID, Status: row.Status, Reference: row.Report})
			for _, reconciliation := range row.Reconciliations {
				e.emit(Event{Kind: "ALERT_RECONCILED", SessionID: s.summary.SessionID, JobID: row.JobID, Reference: row.Report, Reconciliation: &reconciliation})
			}
		}
	}
	return deadline
}

func (e Engine) postCaptureDiscovery(ctx context.Context, s *sessionState, limit time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for ctx.Err() == nil {
		e.poll(ctx, s)
		terminal := true
		for _, j := range s.jobs {
			if j.Binding == "MATCHED" && !j.Metadata.Terminal() {
				terminal = false
				break
			}
		}
		if terminal {
			return
		}
		timer := time.NewTimer(time.Duration(e.Config.PollSeconds) * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (e Engine) parallel(ctx context.Context, n int, work func(context.Context, int)) {
	var wg sync.WaitGroup
	next := make(chan int)
	for range min(n, e.Config.MaxInflight) {
		wg.Go(func() {
			for i := range next {
				work(ctx, i)
			}
		})
	}
	for i := range n {
		select {
		case next <- i:
		case <-ctx.Done():
			close(next)
			wg.Wait()
			return
		}
	}
	close(next)
	wg.Wait()
}

func (e Engine) fetchJob(ctx context.Context, s *sessionState, i int) {
	j := s.jobs[s.order[i]]
	row := &s.summary.Jobs[i]
	if j.Binding != "MATCHED" {
		row.Codes = append(row.Codes, "UNRESOLVED_RUNNER")
		return
	}
	if !j.Metadata.Terminal() {
		row.Codes = append(row.Codes, "JOB_NOT_TERMINAL")
		return
	}
	r, err := e.Control.Execute(ctx, Request{Operation: FetchJob, Session: s.summary.SessionID, Job: j.Handle}, nil)
	if err != nil || r.State != "COMPLETED" {
		row.Codes = append(row.Codes, "FETCH_FAILED")
	}
}

func (e Engine) processJob(ctx context.Context, s *sessionState, i int) {
	j := s.jobs[s.order[i]]
	if j.Binding != "MATCHED" || !j.Metadata.Terminal() {
		return
	}
	row := &s.summary.Jobs[i]
	for _, step := range []struct {
		op   Operation
		code string
	}{{ProcessArtifacts, "WORKER_FAILED"}, {Finalize, "FINALIZER_FAILED"}} {
		r, err := e.Control.Execute(ctx, Request{Operation: step.op, Session: s.summary.SessionID, Job: j.Handle}, nil)
		if err != nil || r.State != "COMPLETED" {
			row.Codes = append(row.Codes, step.code)
		}
	}
}

func (e Engine) assessJob(ctx context.Context, s *sessionState, i int) {
	j := s.jobs[s.order[i]]
	row := &s.summary.Jobs[i]
	r, err := e.Control.Execute(ctx, Request{Operation: Assess, Session: s.summary.SessionID, Job: j.Handle}, nil)
	if err != nil || r.State != "COMPLETED" || r.Reference == nil {
		row.Codes = append(row.Codes, "ASSESSMENT_FAILED")
		return
	}
	row.Report = r.Reference
	report, err := e.Reports.Read(ctx, *r.Reference)
	if err != nil || report.Assessment.SessionID != s.summary.SessionID || report.ConfigDigest != e.ConfigDigest || report.Assessment.Policy.Digest != e.PolicyDigest || report.Job.Build.Identity != j.Metadata.Build.Identity {
		row.Codes = append(row.Codes, "INVALID_REPORT")
		return
	}
	row.State, row.Status = "ASSESSED", report.Status
	row.Reconciliations = report.Assessment.Reconciliations
}
