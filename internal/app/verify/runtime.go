package verify

import (
	"context"
	"errors"
	"slices"
	"time"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

type runtimeRecord struct {
	Version     string                        `json:"version"`
	CaptureRef  artifact.ObjectReference      `json:"capture_ref"`
	Result      correlate.Result              `json:"result"`
	Uncertainty *correlate.UncertaintyContext `json:"uncertainty,omitempty"`
}

type runtimeObservation struct {
	row   *correlate.AttributedEvent
	index int
}

type runtimeFacts struct {
	manifestBuild  *build.Context
	summary        RuntimeSummary
	events         []runtimeObservation
	problems       []Problem
	seen           map[string]bool
	references     []artifact.ObjectReference
	observed       bool
	available      bool
	scoped         bool
	candidates     []runtimeObservation
	allEvents      []correlate.AttributedEvent
	allScopes      []correlate.Scope
	prefixMismatch bool
	hostExecutions map[string]bool
	hostExcluded   bool
}

func (f *runtimeFacts) problem(status Status, code string, ref *artifact.ObjectReference) {
	if !f.seen[code] {
		f.problems = append(f.problems, Problem{Domain: "runtime", Status: status, Code: code, Reference: ref})
		f.seen[code] = true
	}
}

// readObject also checks the Source contract at this enforcement point. It
// never resolves untrusted paths/URLs or substitutes a newly calculated digest.
func readObject(ctx context.Context, source acquire.Source, ref artifact.ObjectReference, limit int64) ([]byte, error) {
	if source == nil || ref.Validate() != nil || limit <= 0 || limit > acquire.MaxObjectBytes {
		return nil, errors.New("unavailable bounded evidence source")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b, err := source.Get(ctx, ref, limit)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit || acquire.Hash(b) != ref.Digest {
		return nil, errors.New("evidence snapshot integrity mismatch")
	}
	return b, ctx.Err()
}

func verifyRuntime(ctx context.Context, source acquire.Source, q Request) runtimeFacts {
	f := runtimeFacts{seen: map[string]bool{}, summary: RuntimeSummary{Coverage: evidence.CoverageUnknown, ScopeIDs: []string{}, SourceLoss: []SourceLossReport{}, Gaps: []evidence.Gap{}}}
	if q.EvidenceRef == nil {
		f.problem(Inconclusive, "EVIDENCE_MANIFEST_UNAVAILABLE", nil)
		return f
	}
	f.references = append(f.references, *q.EvidenceRef)
	data, err := readObject(ctx, source, *q.EvidenceRef, correlate.MaxManifestBytes)
	if err != nil {
		f.problem(AssessmentError, "EVIDENCE_MANIFEST_READ_FAILED", q.EvidenceRef)
		return f
	}
	m, err := v1.DecodeEvidenceManifest(data)
	if err != nil || !headerMatches(m.ManifestHeader, *q.EvidenceRef, q) {
		f.problem(AssessmentError, "EVIDENCE_MANIFEST_INVALID_BINDING", q.EvidenceRef)
		return f
	}
	f.manifestBuild = &m.Build
	if m.Payload == nil {
		f.problem(producerStatus(m.Failure), "RUNTIME_PRODUCER_UNAVAILABLE", q.EvidenceRef)
		return f
	}
	f.summary.Coverage, f.summary.Window, f.summary.Gaps, f.summary.Object = m.Payload.Coverage.Status, m.Payload.ObservationWindow, m.Payload.Gaps, &m.Payload.Reference
	f.references = append(f.references, m.Payload.Reference)
	data, err = readObject(ctx, source, m.Payload.Reference, q.Limits.Runtime)
	if err != nil {
		f.problem(AssessmentError, "RUNTIME_OBJECT_READ_FAILED", &m.Payload.Reference)
		return f
	}
	var record runtimeRecord
	if jsoninput.Decode(data, &record, true) != nil || validateRuntimeRecord(record) != nil || bindRuntime(record, *m.Payload, q) != nil {
		f.problem(AssessmentError, "RUNTIME_OBJECT_INVALID_BINDING", &m.Payload.Reference)
		return f
	}
	f.available = true
	if ctx.Err() == nil && !matchCheckpointPrefixes(ctx, record, q.CheckpointPrefixes) {
		f.prefixMismatch = true
		f.available = false
		f.problem(AssessmentError, "CHECKPOINT_EVENT_PREFIX_MISMATCH", &m.Payload.Reference)
	}
	f.inspect(ctx, record, m, q)
	return f
}

func headerMatches(h v1.ManifestHeader, ref artifact.ObjectReference, q Request) bool {
	return h.ManifestID == ref.ID && h.WorkflowID == q.WorkflowID && h.Build.Consistent(q.Build)
}

func producerStatus(f *v1.Failure) Status {
	if f != nil && (f.Code == v1.ProducerError || f.Code == v1.InvalidInput || f.Code == v1.UnsupportedInput) {
		return AssessmentError
	}
	return Inconclusive
}

func (f *runtimeFacts) inspect(ctx context.Context, record runtimeRecord, m v1.EvidenceManifest, q Request) {
	f.allEvents, f.allScopes = record.Result.Events, record.Result.Scopes
	p := m.Payload
	f.scoped = record.Uncertainty != nil
	if f.scoped {
		f.hostExecutions = correlate.UnattributedHostExecutions(record.Result.Events, record.Uncertainty.HostPIDNamespace.Inum)
	}
	gaps := p.Gaps
	if f.scoped {
		gaps = record.Uncertainty.GapsFor(q.Build.Identity, q.Roles)
	}
	for _, gap := range gaps {
		f.problem(Inconclusive, string(gap.Code), &p.Reference)
	}
	if m.State != v1.Finalized {
		f.problem(producerStatus(m.Failure), "RUNTIME_NOT_FINALIZED", q.EvidenceRef)
	}
	if q.HostID == "" || q.BootID == "" {
		f.available = false
		f.problem(Inconclusive, "EXPECTED_HOST_BOOT_UNAVAILABLE", &p.Reference)
		return
	}
	f.inspectBounds(p, q)
	target := map[string]build.ExecutionScope{}
	scopeBytes := 2 // Include the JSON array brackets in the summary budget.
	for _, s := range p.Scopes {
		target[s.ScopeID] = s
		if scopeBytes+len(s.ScopeID)+3 <= 64<<10 {
			f.summary.ScopeIDs = append(f.summary.ScopeIDs, s.ScopeID)
			scopeBytes += len(s.ScopeID) + 3
		} else {
			f.summary.OmittedScopes++
		}
	}
	slices.Sort(f.summary.ScopeIDs)
	for _, d := range record.Result.Diagnostics {
		if d.Code == "LOCAL_CAPTURE_DROPPED_RECORDS" {
			count := d.Count
			f.summary.LocalDropped = &count
		}
	}
	f.selectEvents(ctx, record.Result.Events, target, q)
	if !f.observed {
		f.problem(Inconclusive, "NO_ELIGIBLE_RUNTIME_OBSERVATION", &p.Reference)
	}
}

func (f *runtimeFacts) inspectBounds(p *evidence.Bundle, q Request) {
	if q.JobWindow == nil || p.ObservationWindow == nil {
		f.problem(Inconclusive, "JOB_OR_OBSERVATION_WINDOW_UNKNOWN", &p.Reference)
	} else if q.JobWindow.From.Before(p.ObservationWindow.From) || q.JobWindow.Until.After(p.ObservationWindow.Until) {
		f.problem(Inconclusive, "JOB_OUTSIDE_OBSERVATION_WINDOW", &p.Reference)
	}
	if p.Coverage.Status == evidence.CoveragePartial {
		f.problem(Inconclusive, "PARTIAL_OBSERVATION", &p.Reference)
	}
	if p.EventLoss.Status == evidence.LossReported {
		f.problem(Inconclusive, "EVENT_LOSS_REPORTED", &p.Reference)
	}
	if q.Build.ValidateComplete() != nil {
		f.problem(Inconclusive, "EXPECTED_BUILD_CONTEXT_INCOMPLETE", &p.Reference)
	}
}

func (f *runtimeFacts) selectEvents(ctx context.Context, events []correlate.AttributedEvent, scopes map[string]build.ExecutionScope, q Request) {
	observed := map[string]bool{}
	for i := range events {
		if ctx.Err() != nil {
			f.problem(AssessmentError, "RUNTIME_VERIFICATION_CANCELED", f.summary.Object)
			return
		}
		a := &events[i]
		if a.Event.Kind == correlate.SourceLoss {
			f.sourceLoss(i, a.Event)
			continue
		}
		if a.Resolution != "MATCHED" {
			f.unresolved(runtimeObservation{row: a, index: i}, q)
			continue
		}
		scope, target := scopes[a.ScopeID]
		if !target || !slices.Contains(q.Roles, scope.Role) {
			continue
		}
		if !f.usableSource(a) || !f.withinWindows(a.Event.At, q.JobWindow) {
			continue
		}
		f.observed = true
		observed[a.ScopeID] = true
		f.events = append(f.events, runtimeObservation{row: a, index: i})
	}
	for _, scope := range scopes {
		if scope.Role == build.RoleUnknown {
			f.problem(Inconclusive, "UNKNOWN_CONTAINER_ROLE", f.summary.Object)
		}
		if slices.Contains(q.Roles, scope.Role) && !observed[scope.ScopeID] {
			f.problem(Inconclusive, "UNOBSERVED_ELIGIBLE_SCOPE", f.summary.Object)
		}
	}
}

func (f *runtimeFacts) unresolved(observation runtimeObservation, q Request) {
	if !f.scoped {
		f.problem(Inconclusive, "UNRESOLVED_RUNTIME_CANDIDATE", f.summary.Object)
		return
	}
	at := observation.row.Event.At
	if !outsideWindow(at, q.JobWindow) && !outsideWindow(at, f.summary.Window) {
		if observation.row.Event.Kind == correlate.ProcessExec && f.hostExecutions[observation.row.Event.ExecID] {
			f.hostExcluded = true
			return
		}
		f.candidates = append(f.candidates, observation)
	}
}

func (f *runtimeFacts) usableSource(a *correlate.AttributedEvent) bool {
	if a.Event.Source != "TETRAGON" || a.Event.Kind == correlate.Unsupported {
		f.problem(Inconclusive, "UNSUPPORTED_RUNTIME_SOURCE_OR_KIND", f.summary.Object)
		return false
	}
	if !f.scoped && !a.ProcessObserved {
		f.problem(Inconclusive, "PROCESS_LINKAGE_UNAVAILABLE", f.summary.Object)
	}
	return true
}

func (f *runtimeFacts) withinWindows(at time.Time, job *evidence.ObservationWindow) bool {
	observationMismatch := outsideWindow(at, f.summary.Window)
	jobMismatch := outsideWindow(at, job)
	if observationMismatch {
		f.problem(Inconclusive, "EVENT_OUTSIDE_OBSERVATION_WINDOW", f.summary.Object)
	}
	if jobMismatch {
		f.problem(Inconclusive, "EVENT_OUTSIDE_JOB_WINDOW", f.summary.Object)
	}
	// A scope match is verified separately. Clock/window disagreement makes
	// this row unusable for a finding without changing its stored attribution.
	return !observationMismatch && !jobMismatch
}

func outsideWindow(at time.Time, w *evidence.ObservationWindow) bool {
	return w != nil && (at.Before(w.From) || at.After(w.Until))
}

func (f *runtimeFacts) sourceLoss(index int, e correlate.Event) {
	if len(f.summary.SourceLoss) < 256 {
		f.summary.SourceLoss = append(f.summary.SourceLoss, SourceLossReport{EventIndex: index, Source: e.Source, At: e.At, Count: *e.LossCount})
	} else {
		f.summary.OmittedLoss++
	}
	if *e.LossCount > 0 {
		f.problem(Inconclusive, "SOURCE_LOSS_REPORTED", f.summary.Object)
	}
}
