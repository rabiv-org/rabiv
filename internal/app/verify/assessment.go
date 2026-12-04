package verify

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
	"github.com/rabiv-org/rabiv/internal/domain/provenance"
)

type Status string

const (
	NoViolationObserved Status = "NO_VIOLATION_OBSERVED"
	Inconclusive        Status = "INCONCLUSIVE"
	AssessmentError     Status = "ERROR"
	Violation           Status = "VIOLATION"
	MaxFindingBytes            = 512 << 10
	MaxFindingsPerRule         = 256
	MaxAssessmentBytes         = 2 << 20
)

var ErrAssessmentRequest = errors.New("invalid functional assessment request")

// Request comes from trusted orchestration, not the manifests being checked.
// Sensors names configured capabilities, not verified coverage. JobWindow must
// come from actual job metadata; unknown bounds must remain nil.
type Request struct {
	SessionID          string                      `json:"session_id"`
	AssessmentID       string                      `json:"assessment_id"`
	WorkflowID         string                      `json:"workflow_id"`
	Build              build.Context               `json:"build"`
	HostID             string                      `json:"host_id,omitempty"`
	BootID             string                      `json:"boot_id,omitempty"`
	JobWindow          *evidence.ObservationWindow `json:"job_window,omitempty"`
	Roles              []build.ContainerRole       `json:"runtime_roles"`
	Sensors            []correlate.EventKind       `json:"configured_sensors"`
	EvidenceRef        *artifact.ObjectReference   `json:"evidence_manifest,omitempty"`
	ArtifactRef        *artifact.ObjectReference   `json:"artifact_manifest,omitempty"`
	IndexRef           *artifact.ObjectReference   `json:"artifact_index,omitempty"`
	StaticApplicable   bool                        `json:"static_applicable"`
	JobRef             *artifact.ObjectReference   `json:"job_ref,omitempty"`
	GroupID            string                      `json:"group_id,omitempty"`
	Selection          *ingest.Selection           `json:"selection,omitempty"`
	RecordedAt         time.Time                   `json:"recorded_at"`
	Limits             ReadLimits                  `json:"limits"`
	CheckpointAlerts   []RuntimeAlert              `json:"checkpoint_alerts,omitempty"`
	CheckpointPrefixes []RuntimePrefix             `json:"checkpoint_prefixes,omitempty"`
}

type ReadLimits struct {
	Runtime int64 `json:"runtime"`
	Archive int64 `json:"archive"`
	Subject int64 `json:"subject"`
	SBOM    int64 `json:"sbom"`
}

func (l ReadLimits) defaults() ReadLimits {
	for _, v := range []struct {
		value *int64
		def   int64
	}{{&l.Runtime, correlate.MaxEvidenceBytes}, {&l.Archive, 32 << 20}, {&l.Subject, 16 << 20}, {&l.SBOM, 8 << 20}} {
		if *v.value == 0 {
			*v.value = v.def
		}
	}
	return l
}

func (q Request) validate(p policy.Pinned) error {
	var budget correlate.TargetBudget
	if !p.Valid() || budget.Add(q.Build) != nil || q.Build.Validate() != nil || build.ValidateTime(q.RecordedAt) != nil || q.Limits.SBOM > 64<<20 || validateAlertLedger(q.CheckpointAlerts, q, p) != nil || validateCheckpointPrefixes(q.CheckpointPrefixes) != nil {
		return ErrAssessmentRequest
	}
	for _, id := range []string{q.SessionID, q.AssessmentID, q.WorkflowID} {
		if artifact.ValidateID(id) != nil {
			return ErrAssessmentRequest
		}
	}
	for _, ref := range []*artifact.ObjectReference{q.EvidenceRef, q.ArtifactRef, q.IndexRef, q.JobRef} {
		if ref != nil && ref.Validate() != nil {
			return ErrAssessmentRequest
		}
	}
	for _, n := range []int64{q.Limits.Runtime, q.Limits.Archive, q.Limits.Subject, q.Limits.SBOM} {
		if n <= 0 || n > acquire.MaxObjectBytes {
			return ErrAssessmentRequest
		}
	}
	return q.validateScope()
}

func (q Request) validateScope() error {
	if q.JobWindow != nil && q.JobWindow.Validate() != nil || len(q.Roles) > 5 || len(q.Sensors) > 4 {
		return ErrAssessmentRequest
	}
	for _, id := range []string{q.HostID, q.BootID} {
		if id != "" && artifact.ValidateID(id) != nil {
			return ErrAssessmentRequest
		}
	}
	for i, role := range q.Roles {
		if !slices.Contains([]build.ContainerRole{build.RoleBuild, build.RolePredefined, build.RoleCacheInit, build.RoleService, build.RoleUnknown}, role) || slices.Contains(q.Roles[:i], role) {
			return ErrAssessmentRequest
		}
	}
	for i, sensor := range q.Sensors {
		if !slices.Contains([]correlate.EventKind{correlate.ProcessExec, correlate.ProcessExit, correlate.TCPConnect, correlate.FileWriteIntent}, sensor) || slices.Contains(q.Sensors[:i], sensor) {
			return ErrAssessmentRequest
		}
	}
	return q.validateStatic()
}

func (q Request) validateStatic() error {
	if q.StaticApplicable {
		if q.Selection == nil || q.Selection.Validate() != nil || artifact.ValidateID(q.GroupID) != nil || q.IndexRef != nil && q.JobRef == nil {
			return ErrAssessmentRequest
		}
	} else if q.ArtifactRef != nil || q.IndexRef != nil || q.JobRef != nil || q.Selection != nil {
		return ErrAssessmentRequest
	}
	return nil
}

type Sources struct{ Runtime, Static acquire.Source }

// Checks are bounded pure parsers/validators supplied by the composition root.
// They have no network, filesystem lookup, archive-extraction or release port.
type Checks struct {
	Provenance func([]byte, artifact.ObjectReference) provenance.Inspection
	SBOM       func([]byte, artifact.Digest) error
}

type Problem struct {
	Domain    string                    `json:"domain"`
	Status    Status                    `json:"status"`
	Code      string                    `json:"code"`
	Reference *artifact.ObjectReference `json:"reference,omitempty"`
}

type Finding struct {
	Reference  artifact.ObjectReference `json:"reference"`
	EventIndex *int                     `json:"event_index,omitempty"`
	ScopeID    string                   `json:"scope_id,omitempty"`
	At         *time.Time               `json:"at,omitempty"`
	Kind       correlate.EventKind      `json:"kind,omitempty"`
	Value      string                   `json:"value,omitempty"`
	Port       uint16                   `json:"port,omitempty"`
	Subject    string                   `json:"subject,omitempty"`
	Actual     *artifact.Digest         `json:"actual,omitempty"`
	Claimed    *artifact.Digest         `json:"claimed,omitempty"`
}

type RuleResult struct {
	ID         string                     `json:"id"`
	Type       policy.RuleType            `json:"type"`
	Applicable bool                       `json:"applicable"`
	Status     Status                     `json:"status,omitempty"`
	Reasons    []string                   `json:"reasons"`
	References []artifact.ObjectReference `json:"references"`
	Findings   []Finding                  `json:"findings"`
	Omitted    uint64                     `json:"omitted_findings"`
	Evaluated  uint64                     `json:"evaluated_observations"`
}

type RuntimeSummary struct {
	Coverage      evidence.CoverageStatus     `json:"coverage"`
	Window        *evidence.ObservationWindow `json:"window,omitempty"`
	ScopeIDs      []string                    `json:"scope_ids"`
	OmittedScopes uint64                      `json:"omitted_scopes"`
	LocalDropped  *uint64                     `json:"local_dropped,omitempty"`
	Object        *artifact.ObjectReference   `json:"object,omitempty"`
	SourceLoss    []SourceLossReport          `json:"source_loss"`
	OmittedLoss   uint64                      `json:"omitted_source_loss"`
	Gaps          []evidence.Gap              `json:"gaps"`
}

type SourceLossReport struct {
	EventIndex int       `json:"event_index"`
	Source     string    `json:"source"`
	At         time.Time `json:"at"`
	Count      uint64    `json:"count"`
}

// Assessment is an observe-only result, deliberately separate from DecisionRecord.
// JSON consumers must display its limits and omitted detail counts, not infer an
// ALLOW, complete observation, authenticated provenance or publication authority.
type Assessment struct {
	SchemaVersion     string                      `json:"schema_version"`
	SessionID         string                      `json:"session_id"`
	WorkflowID        string                      `json:"workflow_id"`
	AssessmentID      string                      `json:"assessment_id"`
	Build             build.Context               `json:"build"`
	HostID            string                      `json:"host_id,omitempty"`
	BootID            string                      `json:"boot_id,omitempty"`
	RecordedAt        time.Time                   `json:"recorded_at"`
	JobWindow         *evidence.ObservationWindow `json:"job_window,omitempty"`
	Policy            policy.Reference            `json:"policy"`
	Selection         *ingest.Selection           `json:"selection,omitempty"`
	SelectionHash     *artifact.Digest            `json:"selection_digest,omitempty"`
	InventoryComplete *bool                       `json:"inventory_complete,omitempty"`
	ResolvedSubjects  []string                    `json:"resolved_subjects"`
	MissingSelectors  []string                    `json:"missing_selectors"`
	EvidenceRef       *artifact.ObjectReference   `json:"evidence_manifest,omitempty"`
	ArtifactRef       *artifact.ObjectReference   `json:"artifact_manifest,omitempty"`
	IndexRef          *artifact.ObjectReference   `json:"artifact_index,omitempty"`
	Profile           string                      `json:"provenance_profile"`
	ProfileComplete   *bool                       `json:"profile_complete,omitempty"`
	ProvenanceState   string                      `json:"provenance_state"`
	ProvenanceIssues  []string                    `json:"provenance_issues"`
	Origin            provenance.OriginStatus     `json:"provenance_origin"`
	Roles             []build.ContainerRole       `json:"runtime_roles"`
	Sensors           []correlate.EventKind       `json:"configured_sensors"`
	Runtime           RuntimeSummary              `json:"runtime"`
	Status            Status                      `json:"status"`
	RuntimeStatus     Status                      `json:"runtime_status,omitempty"`
	StaticStatus      Status                      `json:"static_status,omitempty"`
	StaticApplies     bool                        `json:"static_applicable"`
	Rules             []RuleResult                `json:"rules"`
	Problems          []Problem                   `json:"problems"`
	Limitations       []string                    `json:"limitations"`
	Reconciliations   []AlertReconciliation       `json:"alert_reconciliations,omitempty"`
}

func rank(s Status) int {
	switch s {
	case Violation:
		return 4
	case AssessmentError:
		return 3
	case Inconclusive:
		return 2
	case NoViolationObserved:
		return 1
	}
	return 0
}

func combine(a, b Status) Status {
	if rank(b) > rank(a) {
		return b
	}
	return a
}

func (r *RuleResult) note(status Status, reason string) {
	r.Status = combine(r.Status, status)
	if !slices.Contains(r.Reasons, reason) {
		r.Reasons = append(r.Reasons, reason)
	}
}

type findingBudget struct{ remaining int }

func (b *findingBudget) add(r *RuleResult, f Finding) {
	if b.remaining > 0 && len(r.Findings) < MaxFindingsPerRule {
		encoded, err := json.Marshal(f)
		if err == nil && len(encoded) <= b.remaining {
			b.remaining -= len(encoded)
			r.Findings = append(r.Findings, f)
			return
		}
		b.remaining = 0
	}
	r.Omitted++ // Evaluation still runs; detail exhaustion never erases a verdict.
}
