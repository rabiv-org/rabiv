package verify

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
)

var errRuntimeBinding = errors.New("invalid derived runtime evidence")

func validateRuntimeRecord(r runtimeRecord) error {
	v := r.Result
	if r.CaptureRef.Validate() != nil || !validUncertaintyVersion(r) {
		return errRuntimeBinding
	}
	if !boundedRuntimeRows(v) {
		return errRuntimeBinding
	}
	for _, a := range v.Events {
		if a.Event.Validate() != nil || artifact.ValidateID(a.Event.Source) != nil || !validResolution(a) {
			return errRuntimeBinding
		}
	}
	if err := correlate.CheckScopeClaims(v.Scopes, v.Events); err != nil {
		return err
	}
	if err := correlate.CheckProcessLinks(v.Events); err != nil {
		return err
	}
	return validateRuntimeNotes(v)
}

func validUncertaintyVersion(r runtimeRecord) bool {
	switch r.Version {
	case "runtime-evidence/v1":
		return r.Uncertainty == nil
	case "runtime-evidence/v2":
		return r.Uncertainty != nil && r.Uncertainty.Validate(r.Result) == nil
	}
	return false
}

func boundedRuntimeRows(v correlate.Result) bool {
	return v.Scopes != nil && v.Events != nil && v.Gaps != nil && v.Diagnostics != nil && len(v.Scopes) <= correlate.MaxCaptureRecords && len(v.Events) <= correlate.MaxCaptureRecords && len(v.Diagnostics) <= correlate.MaxDiagnosticRecords
}

func validateRuntimeNotes(v correlate.Result) error {
	seen := map[evidence.GapCode]bool{}
	for _, g := range v.Gaps {
		if g.Validate() != nil || seen[g.Code] {
			return errRuntimeBinding
		}
		seen[g.Code] = true
	}
	diagnostics := map[string]bool{}
	for _, d := range v.Diagnostics {
		if artifact.ValidateID(d.Code) != nil || diagnostics[d.Code] {
			return errRuntimeBinding
		}
		diagnostics[d.Code] = true
	}
	return nil
}

func validResolution(a correlate.AttributedEvent) bool {
	if a.Event.Kind == correlate.SourceLoss {
		return a.Resolution == "SOURCE_REPORT" && a.ScopeID == "" && a.JobID == ""
	}
	switch a.Resolution {
	case "MATCHED":
		return a.ScopeID != "" && a.JobID != ""
	case "AMBIGUOUS", "UNRESOLVED":
		return a.ScopeID == "" && a.JobID == "" && a.Event.ContainerID != ""
	case "NO_CONTAINER_ID":
		return a.ScopeID == "" && a.JobID == "" && a.Event.ContainerID == ""
	}
	return false
}

func bindRuntime(r runtimeRecord, b evidence.Bundle, q Request) error {
	if !r.bindHostPIDNamespace(q.HostID, q.BootID, q.SessionID, false) {
		return errRuntimeBinding
	}
	if r.Uncertainty != nil && !bindUncertainty(*r.Uncertainty, b, q) {
		return errRuntimeBinding
	}
	target := map[string]build.ExecutionScope{}
	for _, s := range r.Result.Scopes {
		if q.HostID != "" && s.Execution.HostID != q.HostID || q.BootID != "" && s.Execution.BootID != q.BootID {
			return errRuntimeBinding
		}
		if s.Build == q.Build.Identity {
			target[s.Execution.ScopeID] = s.Execution
		}
	}
	if len(target) != len(b.Scopes) {
		return errRuntimeBinding
	}
	for _, s := range b.Scopes {
		other, ok := target[s.ScopeID]
		if !ok || !sameExecution(s, other) {
			return errRuntimeBinding
		}
	}
	if err := bindRuntimeGaps(r.Result.Gaps, b); err != nil {
		return err
	}
	return bindObservations(r.Result, b, target)
}

func (r runtimeRecord) bindHostPIDNamespace(host, boot, session string, checkpoint bool) bool {
	if r.Uncertainty == nil || r.Uncertainty.HostPIDNamespace == (correlate.HostPIDNamespace{}) {
		return true
	}
	n := r.Uncertainty.HostPIDNamespace
	if host == "" || boot == "" || session == "" || n.HostID != host || n.BootID != boot || n.CaptureID != r.CaptureRef.ID {
		return false
	}
	if !checkpoint {
		return n.CaptureID == "capture-"+session
	}
	prefix := "checkpoint-" + session + "-"
	sequence, err := strconv.Atoi(strings.TrimPrefix(n.CaptureID, prefix))
	return err == nil && sequence > 0 && sequence <= MaxCheckpointCount && n.CaptureID == prefix+strconv.Itoa(sequence)
}

func bindUncertainty(u correlate.UncertaintyContext, b evidence.Bundle, q Request) bool {
	if b.ObservationWindow == nil || !u.Window.From.Equal(b.ObservationWindow.From) || !u.Window.Until.Equal(b.ObservationWindow.Until) {
		return false
	}
	for _, j := range u.Jobs {
		if j.Build == q.Build.Identity {
			return true
		}
	}
	return false
}

func bindRuntimeGaps(gaps []evidence.Gap, b evidence.Bundle) error {
	for _, g := range gaps {
		if !slices.Contains(b.Gaps, g) {
			return errRuntimeBinding
		}
	}
	for _, g := range b.Gaps {
		if slices.Contains(gaps, g) {
			continue
		}
		if g.Code != evidence.UnresolvedScope || len(b.Scopes) != 0 && len(b.Observations) != 0 {
			return errRuntimeBinding
		}
	}
	return nil
}

func sameExecution(a, b build.ExecutionScope) bool {
	ends := a.EndedAt == nil && b.EndedAt == nil || a.EndedAt != nil && b.EndedAt != nil && a.EndedAt.Equal(*b.EndedAt)
	return a.ScopeID == b.ScopeID && a.HostID == b.HostID && a.BootID == b.BootID && a.Container == b.Container && a.Role == b.Role && a.RawRole == b.RawRole && a.StartedAt.Equal(b.StartedAt) && ends
}

func bindObservations(r correlate.Result, b evidence.Bundle, target map[string]build.ExecutionScope) error {
	type pair struct{ scope, source string }
	counts := map[pair]uint64{}
	positiveSourceLoss := false
	for _, a := range r.Events {
		if a.Event.Kind == correlate.SourceLoss && *a.Event.LossCount > 0 {
			positiveSourceLoss = true
		}
		if _, ok := target[a.ScopeID]; ok && a.Resolution == "MATCHED" {
			counts[pair{a.ScopeID, a.Event.Source}]++
		}
	}
	for _, o := range b.Observations {
		key := pair{o.ScopeID, o.EventSource}
		if o.EventCount != nil && *o.EventCount != counts[key] {
			return errRuntimeBinding
		}
		delete(counts, key)
	}
	if len(counts) != 0 {
		return errRuntimeBinding
	}
	return bindLoss(r.Diagnostics, b.EventLoss, positiveSourceLoss)
}

func bindLoss(diagnostics []correlate.Diagnostic, loss evidence.EventLoss, positiveSourceLoss bool) error {
	local := uint64(0)
	for _, d := range diagnostics {
		if d.Code == "LOCAL_CAPTURE_DROPPED_RECORDS" {
			local = d.Count
		}
	}
	if (local > 0 || positiveSourceLoss) && loss.Status != evidence.LossReported {
		return errRuntimeBinding
	}
	if loss.Source == "LOCAL_CAPTURE_LIMIT" && (loss.Count == nil || *loss.Count != local || positiveSourceLoss) {
		return errRuntimeBinding
	}
	if loss.Source == "CAPTURE_REPORTS" && !positiveSourceLoss {
		return errRuntimeBinding
	}
	return nil
}
