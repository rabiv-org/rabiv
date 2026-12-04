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
	if !f.available || !f.observed {
		r.note(Inconclusive, "RUNTIME_OBSERVATION_UNAVAILABLE")
		return r
	}
	kind := runtimeKind(rule.Type)
	for _, observation := range f.events {
		if ctx.Err() != nil {
			r.note(AssessmentError, "EVALUATION_CANCELED")
			return r
		}
		e := observation.row.Event
		if e.Kind != kind {
			continue
		}
		matches, usable, value := runtimeMatch(rule, e)
		if !usable {
			r.note(Inconclusive, "RUNTIME_VALUE_UNUSABLE")
			continue
		}
		r.Evaluated++
		violates := matches
		if rule.Type == policy.ProcessAllow || rule.Type == policy.TCPAllow {
			violates = !matches
		}
		if violates {
			r.note(Violation, "RUNTIME_RULE_VIOLATED")
			index, at := observation.index, e.At
			budget.add(&r, Finding{Reference: *f.summary.Object, EventIndex: &index, ScopeID: observation.row.ScopeID, At: &at, Kind: kind, Value: value, Port: e.DestinationPort})
		}
	}
	if r.Evaluated == 0 && !slices.Contains(q.Sensors, kind) {
		r.note(Inconclusive, "SENSOR_FAMILY_UNAVAILABLE")
	} else {
		r.note(NoViolationObserved, "OBSERVATIONAL_CHECK_EVALUATED")
	}
	return r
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
