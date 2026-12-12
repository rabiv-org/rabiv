package monitor

import (
	"time"

	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

// Observation is an optional, synchronous display port. Borrowed data is valid
// for the call only; consumers must bound/copy it before asynchronous work.
// It carries no control authority and never replaces Notify or role ACKs.
type Observation struct {
	SessionID                string
	Phase                    string
	NominalStart, NominalEnd *time.Time
	DurationSeconds          int
	Ready                    *bool
	CaptureOutcome           string
	Job                      *ObservedJob
	Checkpoints              *ProvisionalSummary
	Alert                    *ObservedAlert
	DiscoveryIncomplete      *bool
}

type ObservedJob struct {
	ID, Name, CIStatus, Binding, State, Status string
	Report                                     *artifact.ObjectReference
}

type ObservedAlert struct {
	ID, JobID, RuleID, RuleType, Kind, Value string
	Port                                     uint16
	At                                       time.Time
	Total                                    int
}

func (e Engine) observe(value Observation) {
	if e.Observe != nil {
		e.Observe(value)
	}
}

func (e Engine) phase(s *sessionState, phase string) {
	e.observe(Observation{SessionID: s.summary.SessionID, Phase: phase})
}

func (e Engine) observeCheckpoints(s *sessionState) {
	e.observe(Observation{SessionID: s.summary.SessionID, Checkpoints: &s.summary.Provisional})
}

func (e Engine) observeDiscovery(s *sessionState, jobs []RegisteredJob) {
	if e.Observe == nil {
		return
	}
	for _, candidate := range jobs {
		j, ok := s.jobs[candidate.Handle]
		if !ok {
			continue
		}
		row := ObservedJob{ID: j.Metadata.Build.Identity.JobID, Name: j.Metadata.Name, CIStatus: j.Metadata.Status, Binding: j.Binding, State: "ADMITTED"}
		e.observe(Observation{SessionID: s.summary.SessionID, Job: &row})
	}
	e.observe(Observation{SessionID: s.summary.SessionID, DiscoveryIncomplete: &s.summary.DiscoveryIncomplete})
}

func (e Engine) observeCapture(s *sessionState, r operationCompletion) {
	outcome := "UNCONFIRMED"
	if r.err == nil && r.reply.State == "COMPLETED" {
		outcome = "SUCCEEDED"
	}
	if r.err == nil && r.reply.State == "FAILED" {
		outcome = "FAILED"
	}
	e.observe(Observation{SessionID: s.summary.SessionID, CaptureOutcome: outcome, Checkpoints: &s.summary.Provisional})
}
