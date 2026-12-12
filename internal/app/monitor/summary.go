package monitor

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"strings"

	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

// DecodeSummary is a read boundary for the existing persisted schema. Optional
// and nullable historical slices remain valid; this does not change producers.
func DecodeSummary(data []byte) (Summary, error) {
	var s Summary
	if len(data) > MaxReportBytes || jsoninput.Decode(data, &s, false) != nil || jsonv2.Unmarshal(data, &s, json.DefaultOptionsV1(), jsonv2.RejectUnknownMembers(true), jsonv2.MatchCaseInsensitiveNames(false)) != nil || validateSummary(s) != nil {
		return s, ErrRequest
	}
	return s, nil
}

func validateSummary(s Summary) error {
	if validateSummaryHeader(s) != nil || validateSummaryJobs(s.Jobs) != nil {
		return ErrRequest
	}
	for _, j := range s.Excluded {
		var budget correlate.TargetBudget
		if j.Build.Validate() != nil || budget.Add(build.Context{Identity: j.Build}) != nil || !summaryCodes([]string{j.Reason}, 1) {
			return ErrRequest
		}
	}
	return validateProvisional(s.Provisional)
}

func validateSummaryHeader(s Summary) error {
	if s.Version != "session-report/v1" || !summaryID(s.SessionID) || s.ConfigDigest.Validate() != nil || s.PolicyDigest.Validate() != nil || build.ValidateTime(s.StartedAt) != nil || build.ValidateTime(s.FinishedAt) != nil || s.FinishedAt.Before(s.StartedAt) || len(s.Jobs) > 1024 || len(s.Excluded) > 128 || !summaryCodes(s.Codes, 128) || s.CaptureRef != nil && s.CaptureRef.Validate() != nil {
		return ErrRequest
	}
	return nil
}

func validateSummaryJobs(jobs []JobSummary) error {
	ids, handles := map[string]bool{}, map[string]bool{}
	for _, j := range jobs {
		if validateSummaryJob(j) != nil || ids[j.JobID] || handles[j.Handle] {
			return ErrRequest
		}
		ids[j.JobID], handles[j.Handle] = true, true
	}
	return nil
}

func validateSummaryJob(j JobSummary) error {
	if !summaryID(j.Handle) || !summaryJobID(j.JobID) || !summaryCodes([]string{j.Binding}, 1) || !summaryCodes(j.Codes, 16) || j.State != "ASSESSED" && j.State != "INCOMPLETE" || j.Status != "" && !validStatus(j.Status) || j.Report != nil && j.Report.Validate() != nil {
		return ErrRequest
	}
	if j.State == "ASSESSED" && (j.Report == nil || !validStatus(j.Status)) {
		return ErrRequest
	}
	return nil
}

func validateProvisional(p ProvisionalSummary) error {
	for _, n := range []int{p.Requested, p.Completed, p.Coalesced, p.Skipped, p.Failed, p.Alerts} {
		if n < 0 || n > 32768 {
			return ErrRequest
		}
	}
	if p.Completed > MaxSessionCheckpoints || p.Alerts > 256 || len(p.Reports) > MaxSessionCheckpoints || !summaryCodes(p.Codes, 16) {
		return ErrRequest
	}
	seen := map[string]bool{}
	for _, ref := range p.Reports {
		if ref.Validate() != nil || seen[ref.ID] {
			return ErrRequest
		}
		seen[ref.ID] = true
	}
	if c := p.Capture; c != nil {
		for _, n := range []int{c.Attempts, c.Committed, c.Coalesced, c.Skipped, c.Failed} {
			if n < 0 || n > 32768 {
				return ErrRequest
			}
		}
	}
	return nil
}

func summaryID(id string) bool { return artifact.ValidateID(id) == nil && id != "." && id != ".." }

func summaryJobID(id string) bool {
	return id != "" && len(id) <= int(correlate.MaxIdentityBytes) && id[0] != '0' && strings.IndexFunc(id, func(r rune) bool { return r < '0' || r > '9' }) == -1
}

func summaryCodes(codes []string, limit int) bool {
	if len(codes) > limit {
		return false
	}
	for _, code := range codes {
		if !summaryID(code) {
			return false
		}
	}
	return true
}
