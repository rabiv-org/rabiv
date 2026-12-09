package verify

import (
	"context"
	"net/netip"
	"slices"

	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

// The same runtime handler is used after committed-input validation; future
// provisional evaluation must enter through that validation boundary too.
func evaluateRuntime(ctx context.Context, rule policy.Rule, f runtimeFacts, q Request, budget *findingBudget) RuleResult {
	r := newRuleResult(rule, true, f.references)
	for _, p := range f.problems {
		r.note(p.Status, p.Code)
	}
	if f.hostExcluded && runtimeKind(rule.Type) == correlate.ProcessExec {
		r.note(NoViolationObserved, "HOST_EXECUTION_OUT_OF_SCOPE")
	}
	if !f.available || !f.observed {
		r.note(Inconclusive, "RUNTIME_OBSERVATION_UNAVAILABLE")
		return r
	}
	kind := runtimeKind(rule.Type)
	if !inspectCandidates(ctx, &r, rule, f.candidates) {
		return r
	}
	for _, observation := range f.events {
		if ctx.Err() != nil {
			r.note(AssessmentError, "EVALUATION_CANCELED")
			return r
		}
		e := observation.row.Event
		if e.Kind != kind {
			continue
		}
		f.evaluateObservation(&r, rule, observation, budget)
	}
	if r.Evaluated == 0 && !slices.Contains(q.Sensors, kind) {
		r.note(Inconclusive, "SENSOR_FAMILY_UNAVAILABLE")
	} else {
		r.note(NoViolationObserved, "OBSERVATIONAL_CHECK_EVALUATED")
	}
	return r
}

func (f runtimeFacts) evaluateObservation(r *RuleResult, rule policy.Rule, observation runtimeObservation, budget *findingBudget) {
	e := observation.row.Event
	if f.scoped && !observation.row.ProcessObserved {
		r.note(Inconclusive, "PROCESS_LINKAGE_UNAVAILABLE")
	}
	matches, usable, value := runtimeMatch(rule, e)
	if !usable {
		r.note(Inconclusive, "RUNTIME_VALUE_UNUSABLE")
		return
	}
	r.Evaluated++
	violates := matches
	if rule.Type == policy.ProcessAllow || rule.Type == policy.TCPAllow {
		violates = !matches
	}
	if violates {
		r.note(Violation, "RUNTIME_RULE_VIOLATED")
		index, at := observation.index, e.At
		budget.add(r, Finding{Reference: *f.summary.Object, EventIndex: &index, ScopeID: observation.row.ScopeID, At: &at, Kind: e.Kind, Value: value, Port: e.DestinationPort})
	}
}

func inspectCandidates(ctx context.Context, r *RuleResult, rule policy.Rule, candidates []runtimeObservation) bool {
	for _, candidate := range candidates {
		if ctx.Err() != nil {
			r.note(AssessmentError, "EVALUATION_CANCELED")
			return false
		}
		inspectCandidate(r, rule, candidate.row)
	}
	return true
}

func inspectCandidate(r *RuleResult, rule policy.Rule, row *correlate.AttributedEvent) {
	e := row.Event
	if e.Kind == correlate.Unsupported {
		r.note(Inconclusive, "UNSUPPORTED_RUNTIME_SOURCE_OR_KIND")
		return
	}
	if e.Kind != runtimeKind(rule.Type) {
		return
	}
	matches, usable, _ := runtimeMatch(rule, e)
	if rule.Type == policy.ProcessAllow || rule.Type == policy.TCPAllow {
		matches = !matches
	}
	// Unknown identity cannot establish a finding, or count as adequate job
	// observation. Only a usable, definitely nonviolating value can be irrelevant
	// to this rule; its unresolved row and original gap remain in the evidence.
	if !usable || matches || row.Resolution == "AMBIGUOUS" || e.Source != "TETRAGON" {
		r.note(Inconclusive, "UNRESOLVED_RUNTIME_CANDIDATE")
	}
}

func runtimeKind(t policy.RuleType) correlate.EventKind {
	switch t {
	case policy.ProcessAllow, policy.ProcessDeny:
		return correlate.ProcessExec
	case policy.TCPAllow, policy.TCPDeny:
		return correlate.TCPConnect
	case policy.FileWriteDeny:
		return correlate.FileWriteIntent
	}
	return correlate.Unsupported
}

func runtimeMatch(r policy.Rule, e correlate.Event) (matches, usable bool, value string) {
	switch r.Type {
	case policy.ProcessAllow, policy.ProcessDeny:
		return r.MatchesExecutable(e.Binary), policy.ValidPath(e.Binary), e.Binary
	case policy.FileWriteDeny:
		return r.MatchesFile(e.FilePath), policy.ValidPath(e.FilePath) && e.WriteMask&2 != 0, e.FilePath
	case policy.TCPAllow, policy.TCPDeny:
		addr, err := netip.ParseAddr(e.DestinationAddress)
		if err != nil || addr.Zone() != "" || e.DestinationPort == 0 {
			return false, false, ""
		}
		return r.MatchesTCP(addr, e.DestinationPort), true, addr.Unmap().String()
	}
	return false, false, ""
}
