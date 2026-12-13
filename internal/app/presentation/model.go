package presentation

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

const (
	Version          = "presentation/v1"
	MaxSnapshotBytes = 1 << 20
	MaxRowsBytes     = 768 << 10
	MaxOtherBytes    = 64 << 10
	MaxRowBytes      = 4 << 10
	MaxRecentAlerts  = 5
)

var (
	ErrInvalid     = errors.New("invalid presentation data")
	ErrUnavailable = errors.New("presentation data unavailable")
	ErrPermission  = errors.New("report access denied; use the configured Operator identity")
	ErrMissing     = errors.New("committed report not available")
	ErrNotAssessed = errors.New("job has no final assessment; inspect its session summary")
)

type Identity struct {
	SessionID    string `json:"session_id"`
	InvocationID string `json:"invocation_id"`
	BootID       string `json:"boot_id"`
}

type Capture struct {
	NominalStart    *time.Time `json:"nominal_start"`
	NominalEnd      *time.Time `json:"nominal_end"`
	DurationSeconds *int       `json:"duration_seconds"`
	Ready           *bool      `json:"ready"`
	Outcome         string     `json:"outcome"`
}

type Job struct {
	ID        string                    `json:"job_id"`
	Name      string                    `json:"name"`
	CIStatus  string                    `json:"ci_status"`
	Binding   string                    `json:"binding"`
	State     string                    `json:"state"`
	Status    verify.Status             `json:"status,omitempty"`
	Report    *artifact.ObjectReference `json:"report,omitempty"`
	Truncated bool                      `json:"display_truncated"`
}

type Jobs struct {
	Admitted int   `json:"admitted"`
	Rows     []Job `json:"rows"`
	Omitted  int   `json:"omitted"`
}

type Checkpoints struct {
	Enabled   *bool                    `json:"enabled"`
	Requested int                      `json:"requested"`
	Completed int                      `json:"completed"`
	Coalesced int                      `json:"coalesced"`
	Skipped   int                      `json:"skipped"`
	Failed    int                      `json:"failed"`
	Omitted   uint64                   `json:"omitted"`
	Codes     []string                 `json:"codes"`
	Capture   *collect.CheckpointStats `json:"capture"`
}

type Alert struct {
	ID        string    `json:"id"`
	JobID     string    `json:"job_id"`
	RuleID    string    `json:"rule_id"`
	RuleType  string    `json:"rule_type"`
	Kind      string    `json:"kind"`
	Value     string    `json:"value"`
	Port      uint16    `json:"port,omitempty"`
	At        time.Time `json:"at"`
	Truncated bool      `json:"display_truncated"`
}

type Alerts struct {
	Total          int     `json:"total"`
	Recent         []Alert `json:"recent"`
	DetailsOmitted int     `json:"details_omitted"`
}

type Terminal struct {
	OperationResult *string                   `json:"operation_result"`
	Complete        *bool                     `json:"complete"`
	SummaryRef      *artifact.ObjectReference `json:"summary_ref"`
	SummaryBinding  string                    `json:"summary_binding"`
}

type Limits struct {
	DisplayTruncated uint64   `json:"display_truncated"`
	Codes            []string `json:"availability_codes"`
}

type Snapshot struct {
	Version string `json:"version"`
	Origin  string `json:"origin"`
	Identity
	Sequence            *uint64     `json:"sequence"`
	UpdatedAt           *time.Time  `json:"updated_at"`
	Phase               string      `json:"phase"`
	Capture             *Capture    `json:"capture"`
	Jobs                Jobs        `json:"jobs"`
	DiscoveryIncomplete bool        `json:"discovery_incomplete"`
	Checkpoints         Checkpoints `json:"checkpoints"`
	Alerts              Alerts      `json:"alerts"`
	Terminal            *Terminal   `json:"terminal"`
	Limits              Limits      `json:"limits"`
}

func DecodeSnapshot(data []byte) (Snapshot, error) {
	var s Snapshot
	if len(data) > MaxSnapshotBytes || jsoninput.Decode(data, &s, false) != nil || jsonv2.Unmarshal(data, &s, json.DefaultOptionsV1(), jsonv2.RejectUnknownMembers(true), jsonv2.MatchCaseInsensitiveNames(false)) != nil || s.Validate() != nil {
		return s, ErrInvalid
	}
	return s, nil
}

func (s Snapshot) Validate() error {
	if s.validateEnvelope() != nil {
		return ErrInvalid
	}
	if s.Capture != nil && s.Capture.validate() != nil || validateJobs(s.Jobs) != nil || validateAlerts(s.Alerts) != nil || validateCheckpoints(s.Checkpoints) != nil || !validCodes(s.Limits.Codes) {
		return ErrInvalid
	}
	if s.Phase == "TERMINAL" && s.Terminal == nil {
		return ErrInvalid
	}
	if s.Terminal != nil {
		return s.Terminal.validate(s.Phase, s.Origin)
	}
	return nil
}

func (s Snapshot) validateEnvelope() error {
	if s.Version != Version || !ValidSession(s.SessionID) || !ValidInvocation(s.InvocationID) || artifact.ValidateID(s.BootID) != nil || !oneOf(s.Phase, "STARTING", "CAPTURING", "DRAINING", "ACQUIRING", "PROCESSING_RUNTIME", "PROCESSING_STATIC", "ASSESSING", "FINALIZING", "TERMINAL") {
		return ErrInvalid
	}
	if s.Origin == "published" {
		if s.Sequence == nil || *s.Sequence == 0 || s.UpdatedAt == nil || build.ValidateTime(*s.UpdatedAt) != nil {
			return ErrInvalid
		}
	} else if s.Origin != "committed_summary" || s.Sequence != nil || s.UpdatedAt != nil || s.Phase != "TERMINAL" || s.Terminal == nil {
		return ErrInvalid
	}
	return nil
}

func (t Terminal) validate(phase, origin string) error {
	if phase != "TERMINAL" || !oneOf(t.SummaryBinding, "pinned_reference", "protected_storage", "unavailable") || t.OperationResult != nil && !oneOf(*t.OperationResult, "COMPLETED", "INCOMPLETE", "FAILED") {
		return ErrInvalid
	}
	if t.SummaryBinding == "pinned_reference" {
		if t.SummaryRef == nil || t.SummaryRef.Validate() != nil {
			return ErrInvalid
		}
	} else if t.SummaryRef != nil {
		return ErrInvalid
	}
	if origin == "committed_summary" && (t.Complete == nil || t.OperationResult != nil) {
		return ErrInvalid
	}
	return nil
}

func (c Capture) validate() error {
	if !oneOf(c.Outcome, "PENDING", "SUCCEEDED", "FAILED", "INTERRUPTED", "UNCONFIRMED") || c.NominalStart == nil || c.NominalEnd == nil || c.DurationSeconds == nil || *c.DurationSeconds <= 0 || *c.DurationSeconds > 3600 || build.ValidateTime(*c.NominalStart) != nil || build.ValidateTime(*c.NominalEnd) != nil || c.NominalEnd.Sub(*c.NominalStart) != time.Duration(*c.DurationSeconds)*time.Second {
		return ErrInvalid
	}
	return nil
}

func validateJobs(j Jobs) error {
	if j.Admitted < 0 || j.Admitted > 1024 || j.Omitted < 0 || len(j.Rows)+j.Omitted != j.Admitted {
		return ErrInvalid
	}
	seen := map[string]bool{}
	bytes := 2
	for _, row := range j.Rows {
		if row.validate() != nil || seen[row.ID] {
			return ErrInvalid
		}
		cost := rowBound(row)
		if cost > MaxRowBytes || cost > MaxRowsBytes-bytes {
			return ErrInvalid
		}
		bytes += cost
		seen[row.ID] = true
	}
	return nil
}

func (row Job) validate() error {
	if !ValidJobID(row.ID) || len(row.Name) > 64 || len(row.CIStatus) > 32 || len(row.Binding) > 32 || !oneOf(row.State, "ADMITTED", "INCOMPLETE", "ASSESSED") || row.Status != "" && !ValidStatus(row.Status) || row.Report != nil && row.Report.Validate() != nil {
		return ErrInvalid
	}
	if row.State == "ASSESSED" && (row.Report == nil || !ValidStatus(row.Status)) {
		return ErrInvalid
	}
	return nil
}

func validateAlerts(a Alerts) error {
	if a.Total < 0 || a.Total > verify.MaxCheckpointAlerts || len(a.Recent) > MaxRecentAlerts || len(a.Recent)+a.DetailsOmitted != a.Total {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, row := range a.Recent {
		if artifact.ValidateID(row.ID) != nil || !ValidJobID(row.JobID) || artifact.ValidateID(row.RuleID) != nil || len(row.RuleType) > 64 || len(row.Kind) > 32 || len(row.Value) > 256 || seen[row.ID] || build.ValidateTime(row.At) != nil {
			return ErrInvalid
		}
		seen[row.ID] = true
	}
	return nil
}

func validateCheckpoints(c Checkpoints) error {
	for _, n := range []int{c.Requested, c.Completed, c.Coalesced, c.Skipped, c.Failed} {
		if n < 0 || n > 32768 {
			return ErrInvalid
		}
	}
	if c.Completed > monitor.MaxSessionCheckpoints || !validCodes(c.Codes) {
		return ErrInvalid
	}
	if c.Capture != nil {
		for _, n := range []int{c.Capture.Attempts, c.Capture.Committed, c.Capture.Coalesced, c.Capture.Skipped, c.Capture.Failed} {
			if n < 0 || n > 32768 {
				return ErrInvalid
			}
		}
	}
	return nil
}

func ValidStatus(s verify.Status) bool {
	return s == verify.NoViolationObserved || s == verify.Violation || s == verify.Inconclusive || s == verify.AssessmentError
}

func ValidInvocation(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validCodes(codes []string) bool {
	if len(codes) > 16 {
		return false
	}
	for _, code := range codes {
		if artifact.ValidateID(code) != nil {
			return false
		}
	}
	return true
}

func oneOf(s string, values ...string) bool {
	for _, v := range values {
		if v == s {
			return true
		}
	}
	return false
}

type SummaryRecord struct {
	Value  monitor.Summary
	Bytes  []byte
	Pinned bool
}
type JobRecord struct {
	Value monitor.JobReport
	Bytes []byte
}

type SessionBrief struct {
	SessionID  string    `json:"session_id"`
	StartedAt  time.Time `json:"started_at"`
	Assessed   int       `json:"assessed"`
	Admitted   int       `json:"admitted"`
	Violations int       `json:"violations"`
	Complete   bool      `json:"complete"`
}

type History struct {
	Sessions    []SessionBrief `json:"sessions"`
	Scanned     int            `json:"scanned"`
	Unavailable int            `json:"unavailable"`
	Invalid     int            `json:"invalid"`
	Missing     int            `json:"missing"`
	Partial     bool           `json:"partial"`
	Truncated   bool           `json:"truncated"`
}

func Brief(s monitor.Summary) SessionBrief {
	b := SessionBrief{SessionID: s.SessionID, StartedAt: s.StartedAt, Admitted: len(s.Jobs), Complete: s.Complete()}
	for _, row := range s.Jobs {
		if row.State == "ASSESSED" {
			b.Assessed++
			if row.Status == verify.Violation {
				b.Violations++
			}
		}
	}
	return b
}
