package verify

import (
	"bufio"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"slices"
	"time"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

const (
	MaxCheckpointAlerts       = 256
	MaxCheckpointAlertBytes   = 512 << 10
	MaxCheckpointResultBytes  = 1 << 20
	MaxCheckpointRuntimeBytes = 32 << 20
	MaxCheckpointCount        = 24
	MaxCheckpointRecords      = 10000
)

var ErrCheckpoint = errors.New("invalid runtime checkpoint")

type CheckpointTarget struct {
	Handle  string                `json:"handle"`
	Binding string                `json:"binding"`
	Job     acquire.DiscoveredJob `json:"job"`
}

// RuntimeCheckpointRequest binds immutable accumulated evidence to actual CI
// claims. Window.Until is a snapshot cutoff, never an invented job finish.
type RuntimeCheckpointRequest struct {
	PreviousPrefix *RuntimePrefix             `json:"previous_prefix,omitempty"`
	PreviousAlerts []RuntimeAlert             `json:"previous_alerts,omitempty"`
	SessionID      string                     `json:"session_id"`
	CheckpointID   string                     `json:"checkpoint_id"`
	Sequence       int                        `json:"sequence"`
	CaptureRef     artifact.ObjectReference   `json:"capture_ref"`
	RuntimeRef     artifact.ObjectReference   `json:"runtime_ref"`
	PolicyDigest   artifact.Digest            `json:"policy_digest"`
	ConfigDigest   artifact.Digest            `json:"config_digest"`
	HostID         string                     `json:"host_id"`
	BootID         string                     `json:"boot_id"`
	Window         evidence.ObservationWindow `json:"window"`
	Targets        []CheckpointTarget         `json:"targets"`
	Roles          []build.ContainerRole      `json:"runtime_roles"`
	Sensors        []correlate.EventKind      `json:"configured_sensors"`
	RecordedAt     time.Time                  `json:"recorded_at"`
}

type CheckpointJobResult struct {
	Handle  string   `json:"handle"`
	State   string   `json:"state"`
	Reasons []string `json:"reasons"`
}

// RuntimeAlert is an attributed observation under a pinned rule, not a final
// assessment. EventIndex is the append-only source observation ordinal.
type RuntimeAlert struct {
	Provisional  bool                     `json:"provisional"`
	ID           string                   `json:"id"`
	SessionID    string                   `json:"session_id"`
	CheckpointID string                   `json:"checkpoint_id"`
	Sequence     int                      `json:"sequence"`
	Handle       string                   `json:"handle"`
	Build        build.Identity           `json:"build"`
	HostID       string                   `json:"host_id"`
	BootID       string                   `json:"boot_id"`
	PolicyDigest artifact.Digest          `json:"policy_digest"`
	ConfigDigest artifact.Digest          `json:"config_digest"`
	CaptureRef   artifact.ObjectReference `json:"capture_ref"`
	RuntimeRef   artifact.ObjectReference `json:"runtime_ref"`
	EventIndex   int                      `json:"event_index"`
	EventDigest  artifact.Digest          `json:"event_digest"`
	ScopeID      string                   `json:"scope_id"`
	RuleID       string                   `json:"rule_id"`
	RuleType     policy.RuleType          `json:"rule_type"`
	Kind         correlate.EventKind      `json:"kind"`
	At           time.Time                `json:"at"`
	Value        string                   `json:"value"`
	Port         uint16                   `json:"port,omitempty"`
	Limitations  []string                 `json:"limitations"`
}

type RuntimeCheckpointResult struct {
	Prefix       RuntimePrefix              `json:"prefix"`
	Version      string                     `json:"version"`
	SessionID    string                     `json:"session_id"`
	CheckpointID string                     `json:"checkpoint_id"`
	Sequence     int                        `json:"sequence"`
	ConfigDigest artifact.Digest            `json:"config_digest"`
	PolicyDigest artifact.Digest            `json:"policy_digest"`
	CaptureRef   artifact.ObjectReference   `json:"capture_ref"`
	RuntimeRef   artifact.ObjectReference   `json:"runtime_ref"`
	Window       evidence.ObservationWindow `json:"window"`
	RecordedAt   time.Time                  `json:"recorded_at"`
	Jobs         []CheckpointJobResult      `json:"jobs"`
	Alerts       []RuntimeAlert             `json:"alerts"`
	Omitted      uint64                     `json:"omitted_alerts"`
	Limitations  []string                   `json:"limitations"`
}

var checkpointLimitations = []string{"PROVISIONAL_RUNTIME_ONLY", "ACCUMULATED_SNAPSHOT_NOT_COMPLETE_JOB", "COVERAGE_AND_PRODUCER_AUTHENTICITY_NOT_ESTABLISHED", "FILE_INTENT_AND_TCP_ATTEMPT_NOT_COMPLETED_EFFECTS"}

// EvaluateRuntimeCheckpoint decodes and validates the shared record once. Final
// Assess retains its actual terminal-window and static-evidence requirements.
func EvaluateRuntimeCheckpoint(ctx context.Context, source acquire.Source, q RuntimeCheckpointRequest, pinned policy.Pinned) (RuntimeCheckpointResult, error) {
	q = q.snapshot()
	result := RuntimeCheckpointResult{Version: "runtime-checkpoint-result/v1", SessionID: q.SessionID, CheckpointID: q.CheckpointID, Sequence: q.Sequence, ConfigDigest: q.ConfigDigest, PolicyDigest: q.PolicyDigest, CaptureRef: q.CaptureRef, RuntimeRef: q.RuntimeRef, Window: q.Window, RecordedAt: q.RecordedAt, Jobs: []CheckpointJobResult{}, Alerts: []RuntimeAlert{}, Limitations: slices.Clone(checkpointLimitations)}
	if q.validate(pinned) != nil {
		return result, ErrCheckpoint
	}
	data, err := readObject(ctx, source, q.RuntimeRef, MaxCheckpointRuntimeBytes)
	if err != nil {
		return result, err
	}
	var record runtimeRecord
	if jsoninput.Decode(data, &record, true) != nil || validateRuntimeRecord(record) != nil || !q.bind(record) {
		return result, ErrCheckpoint
	}
	counts := []int{len(record.Result.Events)}
	if q.PreviousPrefix != nil {
		counts = append(counts, q.PreviousPrefix.Count)
	}
	prefixes, err := runtimePrefixes(ctx, record, counts)
	if err != nil || q.PreviousPrefix != nil && prefixes[q.PreviousPrefix.Count] != q.PreviousPrefix.Digest {
		return result, ErrCheckpoint
	}
	result.Prefix = RuntimePrefix{Count: len(record.Result.Events), Digest: prefixes[len(record.Result.Events)]}
	alerts := newCheckpointAlerts(q.PreviousAlerts)
	rules := pinned.Document().Rules
	for _, target := range q.Targets {
		result.Jobs = append(result.Jobs, q.evaluateJob(ctx, target, record, rules, &alerts))
	}
	result.Alerts, result.Omitted = alerts.rows, alerts.omitted

	if ValidateCheckpointResult(result) != nil {
		return result, ErrCheckpoint
	}
	return result, nil
}

func (q RuntimeCheckpointRequest) evaluateJob(ctx context.Context, target CheckpointTarget, record runtimeRecord, rules []policy.Rule, alerts *checkpointAlerts) CheckpointJobResult {
	request, bundle := q.forJob(target, record)
	facts := runtimeFacts{seen: map[string]bool{}, available: true, summary: RuntimeSummary{Coverage: evidence.CoverageUnknown, Window: &q.Window, ScopeIDs: []string{}, SourceLoss: []SourceLossReport{}, Gaps: bundle.Gaps, Object: &q.RuntimeRef}}
	facts.inspect(ctx, record, v1.EvidenceManifest{ManifestHeader: v1.ManifestHeader{State: v1.Finalized}, Payload: &bundle}, request)
	switch {
	case target.Binding != "MATCHED":
		facts.problem(Inconclusive, "JOB_RUNNER_BINDING_UNRESOLVED", &q.RuntimeRef)
		facts.available = false
	case target.Job.StartedAt == nil:
		facts.problem(Inconclusive, "ACTUAL_JOB_START_UNAVAILABLE", &q.RuntimeRef)
		facts.available = false
	case request.JobWindow == nil:
		facts.problem(Inconclusive, "JOB_START_AFTER_CHECKPOINT", &q.RuntimeRef)
		facts.available = false
	}
	job := CheckpointJobResult{Handle: target.Handle, State: "PROVISIONAL", Reasons: []string{}}
	budget := findingBudget{remaining: MaxFindingBytes}
	for _, rule := range rules {
		if !rule.Type.Runtime() {
			continue
		}
		r := evaluateRuntime(ctx, rule, facts, request, &budget)
		job.note(r)
		for _, finding := range r.Findings {
			alerts.add(q.alert(target, rule, finding, record.Result.Events[*finding.EventIndex].Event))
		}
		alerts.omitted += r.Omitted
	}
	return job
}

func (j *CheckpointJobResult) note(r RuleResult) {
	switch {
	case r.Status == Violation:
		j.State = "VIOLATION_PROVISIONAL"
	case j.State != "VIOLATION_PROVISIONAL" && r.Status == AssessmentError:
		j.State = "ERROR"
	case j.State == "PROVISIONAL" && r.Status == Inconclusive:
		j.State = "INCONCLUSIVE"
	}
	for _, reason := range r.Reasons {
		if !slices.Contains(j.Reasons, reason) {
			j.Reasons = append(j.Reasons, reason)
		}
	}
}

type checkpointAlerts struct {
	known       map[string]bool
	used, count int
	rows        []RuntimeAlert
	omitted     uint64
}

func newCheckpointAlerts(previous []RuntimeAlert) checkpointAlerts {
	a := checkpointAlerts{known: make(map[string]bool, len(previous)), used: 2, count: len(previous), rows: []RuntimeAlert{}}
	for _, row := range previous {
		b, _ := json.Marshal(row) // The incoming ledger was already validated.
		a.used += len(b) + 1
		a.known[row.ID] = true
	}
	return a
}

func (a *checkpointAlerts) add(row RuntimeAlert) {
	if a.known[row.ID] {
		return
	}
	b, err := json.Marshal(row)
	if err != nil || a.count == MaxCheckpointAlerts || len(b)+1 > MaxCheckpointAlertBytes-a.used {
		a.omitted++
		return
	}
	a.used += len(b) + 1
	a.count++
	a.known[row.ID] = true
	a.rows = append(a.rows, row)
}

func (q RuntimeCheckpointRequest) bind(record runtimeRecord) bool {
	u := record.Uncertainty
	if !record.bindHostPIDNamespace(q.HostID, q.BootID, q.SessionID, true) {
		return false
	}
	if record.CaptureRef != q.CaptureRef || u == nil || !u.Window.From.Equal(q.Window.From) || !u.Window.Until.Equal(q.Window.Until) || len(u.Jobs) != len(q.Targets) || len(record.Result.Events) > MaxCheckpointRecords {
		return false
	}
	jobs := make(map[build.Identity]bool, len(q.Targets))
	for _, target := range q.Targets {
		jobs[target.Job.Build.Identity] = true
	}
	for _, job := range u.Jobs {
		if !jobs[job.Build] {
			return false
		}
		delete(jobs, job.Build)
	}
	for _, scope := range record.Result.Scopes {
		if scope.Execution.HostID != q.HostID || scope.Execution.BootID != q.BootID {
			return false
		}
	}
	return len(jobs) == 0
}

func (q RuntimeCheckpointRequest) forJob(t CheckpointTarget, record runtimeRecord) (Request, evidence.Bundle) {
	r := Request{SessionID: q.SessionID, Build: t.Job.Build, HostID: q.HostID, BootID: q.BootID, Roles: q.Roles, Sensors: q.Sensors, RecordedAt: q.RecordedAt}
	if t.Job.StartedAt != nil && !t.Job.StartedAt.After(q.Window.Until) {
		until := q.Window.Until
		if t.Job.FinishedAt != nil && t.Job.FinishedAt.Before(until) {
			until = *t.Job.FinishedAt
		}
		r.JobWindow = &evidence.ObservationWindow{From: *t.Job.StartedAt, Until: until}
	}
	b := evidence.Bundle{Reference: q.RuntimeRef, Scopes: []build.ExecutionScope{}, ObservationWindow: &q.Window, Coverage: evidence.ObservationCoverage{Status: evidence.CoverageUnknown}, EventLoss: evidence.EventLoss{Status: evidence.LossUnknown}, Gaps: record.Result.Gaps}
	for _, scope := range record.Result.Scopes {
		if scope.Build == t.Job.Build.Identity {
			b.Scopes = append(b.Scopes, scope.Execution)
		}
	}
	for _, event := range record.Result.Events {
		if event.Event.Kind == correlate.SourceLoss && *event.Event.LossCount > 0 {
			b.EventLoss = evidence.EventLoss{Status: evidence.LossReported}
		}
	}
	for _, d := range record.Result.Diagnostics {
		if d.Code == "LOCAL_CAPTURE_DROPPED_RECORDS" && d.Count > 0 {
			b.EventLoss = evidence.EventLoss{Status: evidence.LossReported}
		}
	}
	return r, b
}

func (q RuntimeCheckpointRequest) alert(t CheckpointTarget, rule policy.Rule, f Finding, event correlate.Event) RuntimeAlert {
	a := RuntimeAlert{Provisional: true, SessionID: q.SessionID, CheckpointID: q.CheckpointID, Sequence: q.Sequence, Handle: t.Handle, Build: t.Job.Build.Identity, HostID: q.HostID, BootID: q.BootID, PolicyDigest: q.PolicyDigest, ConfigDigest: q.ConfigDigest, CaptureRef: q.CaptureRef, RuntimeRef: q.RuntimeRef, EventIndex: *f.EventIndex, EventDigest: eventDigest(event), ScopeID: f.ScopeID, RuleID: rule.ID, RuleType: rule.Type, Kind: f.Kind, At: *f.At, Value: f.Value, Port: f.Port, Limitations: slices.Clone(checkpointLimitations)}
	a.ID = alertID(a)
	return a
}

func eventDigest(event correlate.Event) artifact.Digest {
	b, _ := json.Marshal(event) // Event has no custom marshaler or unsupported values.
	return acquire.Hash(b)
}

func alertID(a RuntimeAlert) string {
	key := struct {
		Session, Host, Boot string
		Build               build.Identity
		Policy, Config      artifact.Digest
		Index               int
		Event               artifact.Digest
		Rule                string
	}{a.SessionID, a.HostID, a.BootID, a.Build, a.PolicyDigest, a.ConfigDigest, a.EventIndex, a.EventDigest, a.RuleID}
	b, _ := json.Marshal(key)
	return "alert-" + acquire.Hash(b).Value
}

func PutCheckpointResult(ctx context.Context, sink acquire.Sink, r RuntimeCheckpointResult) (artifact.ObjectReference, error) {
	if sink == nil || ValidateCheckpointResult(r) != nil {
		return artifact.ObjectReference{}, ErrCheckpoint
	}
	reader, writer := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := bufio.NewWriter(writer)
		err := jsonv2.MarshalWrite(buffer, r, json.DefaultOptionsV1())
		if err == nil {
			err = buffer.Flush()
		}
		_ = writer.CloseWithError(err)
	}()
	ref, err := sink.Put(ctx, r.CheckpointID, reader, MaxCheckpointResultBytes)
	_ = reader.Close()
	<-done
	return ref, err
}

func DecodeCheckpointResult(b []byte) (RuntimeCheckpointResult, error) {
	var r RuntimeCheckpointResult
	if len(b) > MaxCheckpointResultBytes || jsoninput.Decode(b, &r, true) != nil || ValidateCheckpointResult(r) != nil {
		return r, ErrCheckpoint
	}
	return r, nil
}

type checkpointCounter struct{ used int }

func (c *checkpointCounter) Write(p []byte) (int, error) {
	if len(p) > MaxCheckpointResultBytes-c.used {
		return 0, ErrCheckpoint
	}
	c.used += len(p)
	return len(p), nil
}

func (q RuntimeCheckpointRequest) snapshot() RuntimeCheckpointRequest {
	q.Targets = slices.Clone(q.Targets)
	for i := range q.Targets {
		j := &q.Targets[i].Job
		if j.Build.Source != nil {
			value := *j.Build.Source
			j.Build.Source = &value
		}
		if j.CreatedAt != nil {
			value := *j.CreatedAt
			j.CreatedAt = &value
		}
		if j.StartedAt != nil {
			value := *j.StartedAt
			j.StartedAt = &value
		}
		if j.FinishedAt != nil {
			value := *j.FinishedAt
			j.FinishedAt = &value
		}
	}
	q.Roles = slices.Clone(q.Roles)
	q.Sensors = slices.Clone(q.Sensors)
	q.PreviousAlerts = cloneAlerts(q.PreviousAlerts)
	if q.PreviousPrefix != nil {
		value := *q.PreviousPrefix
		q.PreviousPrefix = &value
	}
	return q
}

func cloneAlerts(alerts []RuntimeAlert) []RuntimeAlert {
	alerts = slices.Clone(alerts)
	for i := range alerts {
		alerts[i].Limitations = slices.Clone(alerts[i].Limitations)
	}
	return alerts
}
