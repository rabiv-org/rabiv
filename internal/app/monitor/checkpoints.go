package monitor

import (
	"context"
	"slices"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

const MaxSessionCheckpoints = 24

// CheckpointReports is optional so final-only report stores retain their API.
// Implementations read and hash the exact committed bytes under their channel.
type CheckpointReports interface {
	ReadCheckpoint(context.Context, artifact.ObjectReference) (verify.RuntimeCheckpointResult, error)
}

type ProvisionalSummary struct {
	Enabled   bool                       `json:"enabled"`
	Requested int                        `json:"requested"`
	Completed int                        `json:"completed"`
	Coalesced int                        `json:"coalesced"`
	Skipped   int                        `json:"skipped"`
	Failed    int                        `json:"failed"`
	Alerts    int                        `json:"alerts"`
	Omitted   uint64                     `json:"omitted"`
	Reports   []artifact.ObjectReference `json:"reports,omitempty"`
	Codes     []string                   `json:"codes,omitempty"`
	Capture   *collect.CheckpointStats   `json:"capture,omitempty"`
}

func (s *ProvisionalSummary) note(code string) {
	if !slices.Contains(s.Codes, code) && len(s.Codes) < 16 {
		s.Codes = append(s.Codes, code)
	}
}

type checkpointCompletion struct {
	reply  Reply
	report verify.RuntimeCheckpointResult
	err    error
}

func (e Engine) evaluateCheckpoint(ctx context.Context, sid string) checkpointCompletion {
	r, err := e.Control.Execute(ctx, Request{Operation: EvaluateCheckpoint, Session: sid}, nil)
	result := checkpointCompletion{reply: r, err: err}
	if err != nil || r.State != "COMPLETED" || r.Reference == nil {
		return result
	}
	reader, ok := e.Reports.(CheckpointReports)
	if !ok || r.Reference.Validate() != nil {
		result.err = ErrRequest
		return result
	}
	result.report, result.err = reader.ReadCheckpoint(ctx, *r.Reference)
	return result
}

func (e Engine) acceptCheckpoint(s *sessionState, result checkpointCompletion) {
	defer func() { e.observe(Observation{SessionID: s.summary.SessionID, Checkpoints: &s.summary.Provisional}) }()
	stats := &s.summary.Provisional
	if result.reply.Code == "CLEANUP_UNCONFIRMED" {
		s.live.unsafe = true
		s.live.backgroundExhausted = true
		s.summary.Codes = append(s.summary.Codes, "BACKGROUND_CLEANUP_UNCONFIRMED")
	}
	if result.reply.Code == "RESOURCE_EXHAUSTED" {
		s.live.backgroundExhausted = true
		stats.Skipped++
		stats.note("OPERATION_BUDGET_EXHAUSTED")
		return
	}
	if result.err != nil || result.reply.State != "COMPLETED" {
		stats.Failed++
		stats.note("CHECKPOINT_FAILED")
		return
	}
	if result.reply.Reference == nil {
		stats.Skipped++
		if slices.Contains([]string{"NOT_READY", "UNCHANGED", "NO_TARGETS", "BUDGET_EXHAUSTED", "METADATA_BUDGET_EXHAUSTED"}, result.reply.Code) {
			stats.note(result.reply.Code)
		} else if result.reply.Code != "" {
			stats.note("CHECKPOINT_SKIPPED")
		}
		return
	}
	// Strict decoding bounds each omitted count to 10,000 * MaxRules and the
	// session to 24 results, so this accumulation cannot overflow uint64.
	if e.checkCheckpoint(s, result.report) != nil || result.report.CheckpointID != result.reply.Reference.ID || result.report.Sequence <= s.live.sequence || len(stats.Reports) >= MaxSessionCheckpoints {
		stats.Failed++
		stats.note("INVALID_CHECKPOINT_RESULT")
		return
	}
	stats.Completed++
	s.live.sequence = result.report.Sequence
	stats.Reports = append(stats.Reports, *result.reply.Reference)
	stats.Omitted += result.report.Omitted
	for i := range result.report.Alerts {
		alert := &result.report.Alerts[i]
		if s.live.alerts[alert.ID] {
			continue
		}
		if len(s.live.alerts) == verify.MaxCheckpointAlerts {
			stats.Omitted++
			stats.note("ALERT_LIMIT_EXHAUSTED")
			continue
		}
		s.live.alerts[alert.ID] = true
		stats.Alerts++
		s.summary.ProvisionalAlerts = true
		e.emit(Event{Kind: "EARLY_ALERT", SessionID: s.summary.SessionID, JobID: alert.Build.JobID, Status: verify.Violation, Reference: result.reply.Reference, Alert: alert})
		e.observe(Observation{SessionID: s.summary.SessionID, Alert: &ObservedAlert{ID: alert.ID, JobID: alert.Build.JobID, RuleID: alert.RuleID, RuleType: string(alert.RuleType), Kind: string(alert.Kind), Value: alert.Value, Port: alert.Port, At: alert.At, Total: stats.Alerts}})
	}
}

func (e Engine) checkCheckpoint(s *sessionState, r verify.RuntimeCheckpointResult) error {
	if verify.ValidateCheckpointResult(r) != nil || r.SessionID != s.summary.SessionID || r.ConfigDigest != e.ConfigDigest || r.PolicyDigest != e.PolicyDigest {
		return ErrRequest
	}
	for _, job := range r.Jobs {
		if _, exists := s.jobs[job.Handle]; !exists {
			return ErrRequest
		}
	}
	for _, alert := range r.Alerts {
		j, exists := s.jobs[alert.Handle]
		if !exists || j.Binding != "MATCHED" || j.Metadata.Build.Identity != alert.Build || alert.HostID != e.Config.HostID {
			return ErrRequest
		}
	}
	return nil
}

func checkpointDeadline(now, end time.Time) time.Time {
	return minTime(now.Add(90*time.Second), end)
}
