package monitor

import (
	"context"
	"errors"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
)

var ErrSession = errors.New("monitor session incomplete")

type Reports interface {
	Open(string, string, string) error
	Read(context.Context, artifact.ObjectReference) (JobReport, error)
	PutSummary(context.Context, Summary) (artifact.ObjectReference, error)
}

type JobSummary struct {
	Handle  string                    `json:"handle"`
	JobID   string                    `json:"job_id"`
	Binding string                    `json:"binding"`
	State   string                    `json:"state"`
	Status  verify.Status             `json:"status,omitempty"`
	Report  *artifact.ObjectReference `json:"report,omitempty"`
	Codes   []string                  `json:"codes"`
	// Transient delivery to the event-loop owner. Outcomes are persisted once in
	// the referenced JobReport, not duplicated across the bounded session summary.
	Reconciliations []verify.AlertReconciliation `json:"-"`
}

type Summary struct {
	Version              string                    `json:"version"`
	SessionID            string                    `json:"session_id"`
	ConfigDigest         artifact.Digest           `json:"config_digest"`
	PolicyDigest         artifact.Digest           `json:"policy_digest"`
	StartedAt            time.Time                 `json:"started_at"`
	FinishedAt           time.Time                 `json:"finished_at"`
	Interrupted          bool                      `json:"interrupted"`
	DiscoveryIncomplete  bool                      `json:"discovery_incomplete"`
	ExcludedObservations uint64                    `json:"excluded_observations"`
	Excluded             []ExcludedJob             `json:"excluded"`
	ExcludedTruncated    bool                      `json:"excluded_details_truncated"`
	ProvisionalAlerts    bool                      `json:"provisional_alerts"`
	Provisional          ProvisionalSummary        `json:"provisional"`
	CaptureRef           *artifact.ObjectReference `json:"capture_ref,omitempty"`
	Jobs                 []JobSummary              `json:"jobs"`
	Codes                []string                  `json:"codes"`
}

type ExcludedJob struct {
	Build  build.Identity `json:"build"`
	Reason string         `json:"reason"`
}

type Event struct {
	Kind           string                      `json:"event"`
	SessionID      string                      `json:"session_id"`
	JobID          string                      `json:"job_id,omitempty"`
	Status         verify.Status               `json:"status,omitempty"`
	Reference      *artifact.ObjectReference   `json:"reference,omitempty"`
	Alert          *verify.RuntimeAlert        `json:"alert,omitempty"`
	EmittedAt      time.Time                   `json:"emitted_at"`
	Reconciliation *verify.AlertReconciliation `json:"reconciliation,omitempty"`
}

type Engine struct {
	Config                     Config
	ConfigDigest, PolicyDigest artifact.Digest
	Control                    Control
	Reports                    Reports
	Notify                     func(Event)
	Observe                    func(Observation)
}

type sessionState struct {
	summary Summary
	jobs    map[string]RegisteredJob
	order   []string
	retryAt time.Time
	live    *sessionActivities
}

func (e Engine) Run(ctx context.Context) (Summary, artifact.ObjectReference, error) {
	e.Config.Limits = e.Config.Limits.Defaults()
	var zero artifact.ObjectReference
	if e.Config.Validate() != nil || e.ConfigDigest.Validate() != nil || e.PolicyDigest.Validate() != nil || e.Control == nil || e.Reports == nil {
		return Summary{}, zero, ErrConfig
	}
	opened, err := e.Control.Execute(ctx, Request{Operation: OpenSession, ConfigDigest: e.ConfigDigest, PolicyDigest: e.PolicyDigest}, nil)
	if err != nil || opened.State != "COMPLETED" || artifact.ValidateID(opened.Session) != nil {
		return Summary{}, zero, ErrSession
	}
	s := sessionState{summary: Summary{Version: "session-report/v1", SessionID: opened.Session, ConfigDigest: e.ConfigDigest, PolicyDigest: e.PolicyDigest, StartedAt: time.Now().UTC(), Jobs: []JobSummary{}, Excluded: []ExcludedJob{}, Codes: []string{}}, jobs: map[string]RegisteredJob{}}
	if err = e.Reports.Open(opened.Session, opened.ReportChannel, opened.SummaryChannel); err != nil {
		cleanupErr := e.finishSession(ctx, &s.summary, time.Now().Add(60*time.Second))
		return s.summary, zero, errors.Join(err, cleanupErr)
	}
	e.phase(&s, "STARTING")
	e.captureAndDiscover(ctx, &s)
	s.summary.Interrupted = s.summary.Interrupted || ctx.Err() != nil
	deadline := e.finalize(ctx, &s)
	grace := time.Duration(e.Config.Limits.FinalizationSeconds) * time.Second
	e.phase(&s, "FINALIZING")
	_ = e.finishSession(ctx, &s.summary, deadline.Add(-grace/20))
	s.summary.Interrupted = s.summary.Interrupted || ctx.Err() != nil
	s.summary.FinishedAt = time.Now().UTC()
	persist, cancel := context.WithDeadline(context.WithoutCancel(ctx), minTime(deadline, time.Now().Add(15*time.Second)))
	ref, err := e.Reports.PutSummary(persist, s.summary)
	cancel()
	if err != nil {
		return s.summary, zero, err
	}
	if !s.summary.Complete() {
		return s.summary, ref, ErrSession
	}
	return s.summary, ref, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (e Engine) finishSession(ctx context.Context, s *Summary, deadline time.Time) error {
	cleanup, cancel := context.WithDeadline(context.WithoutCancel(ctx), minTime(deadline, time.Now().Add(60*time.Second)))
	defer cancel()
	r, err := e.Control.Execute(cleanup, Request{Operation: FinishSession, Session: s.SessionID}, nil)
	if err != nil || r.State != "COMPLETED" {
		s.Codes = append(s.Codes, "CLEANUP_UNCONFIRMED")
		return errors.Join(ErrSession, err)
	}
	return nil
}

// Complete is the existing operational completion predicate, not a security verdict.
func (s Summary) Complete() bool {
	if len(s.Codes) > 0 || s.DiscoveryIncomplete || s.Interrupted || len(s.Jobs) == 0 || s.Provisional.Failed > 0 || s.Provisional.Capture != nil && s.Provisional.Capture.Failed > 0 {
		return false
	}
	for _, j := range s.Jobs {
		if j.State != "ASSESSED" || len(j.Codes) > 0 || j.Status == verify.AssessmentError {
			return false
		}
	}
	return true
}

func (e Engine) poll(ctx context.Context, s *sessionState) {
	if s.live != nil && s.live.backgroundExhausted || time.Now().Before(s.retryAt) {
		return
	}
	for page := 1; page > 0 && ctx.Err() == nil; {
		r, err := e.Control.Execute(ctx, Request{Operation: Discover, Session: s.summary.SessionID, Page: page}, nil)
		page = e.acceptDiscovery(s, page, r, err)
	}
}

func (e Engine) acceptDiscovery(s *sessionState, page int, r Reply, err error) int {
	defer e.observeDiscovery(s, r.Jobs)
	// A partial admission page still carries valid updates for known jobs.
	// Only session-wide exhaustion stops background work and preserves the
	// remaining operation reserve, including during post-capture polling.
	if s.live != nil && r.Code == "RESOURCE_EXHAUSTED" && r.State != "PARTIAL" {
		s.live.backgroundExhausted = true
	}
	if err != nil || (r.State != "COMPLETED" && r.State != "PARTIAL") {
		s.summary.DiscoveryIncomplete = true
		s.retryAt = time.Now().Add(time.Duration(min(max(r.RetrySeconds, 0), 60)) * time.Second)
		return 0
	}
	s.observe(r.Jobs, e.Config.Limits.MaxJobs)
	if r.State == "PARTIAL" {
		s.summary.DiscoveryIncomplete = true
		if r.Code != "RESOURCE_EXHAUSTED" {
			return 0
		}
	}
	if r.NextPage != 0 && (r.NextPage <= page || r.NextPage > 1000) {
		s.summary.DiscoveryIncomplete = true
		return 0
	}
	return r.NextPage
}

func (s *sessionState) observe(jobs []RegisteredJob, limit int) {
	for _, j := range jobs {
		if j.Handle == "" {
			s.exclude(j)
			continue
		}
		if _, exists := s.jobs[j.Handle]; !exists {
			if len(s.jobs) >= limit {
				s.summary.DiscoveryIncomplete = true
				j.Binding = "RESOURCE_EXHAUSTED"
				s.exclude(j)
				continue
			}
			s.order = append(s.order, j.Handle)
		}
		s.jobs[j.Handle] = j
	}
}

func (s *sessionState) exclude(j RegisteredJob) {
	s.summary.ExcludedObservations++
	if j.Binding == "RESOURCE_EXHAUSTED" {
		s.summary.DiscoveryIncomplete = true
	}
	for _, old := range s.summary.Excluded {
		if old.Build == j.Metadata.Build.Identity && old.Reason == j.Binding {
			return
		}
	}
	// Details are bounded independently of repeated history/pagination churn.
	// Counts remain observations, not a claim of uniquely discovered jobs.
	if len(s.summary.Excluded) >= 128 {
		s.summary.ExcludedTruncated = true
		return
	}
	s.summary.Excluded = append(s.summary.Excluded, ExcludedJob{Build: j.Metadata.Build.Identity, Reason: j.Binding})
}

func (e Engine) emit(event Event) {
	event.EmittedAt = time.Now().UTC()
	if e.Notify != nil {
		e.Notify(event)
	}
}
