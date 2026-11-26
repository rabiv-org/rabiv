package correlate

import (
	"errors"
	"slices"

	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
)

// CheckScopeClaims rejects contradictions among visible derived scopes, reusing
// the all-ID/epoch matcher. Original unassociated containers are not represented
// here; passing this check cannot independently establish original attribution.
func CheckScopeClaims(scopes []Scope, events []AttributedEvent) error {
	executions := make([]build.ExecutionScope, 0, len(scopes))
	byID := map[string][]*epoch{}
	for i := range scopes {
		s := &scopes[i]
		executions = append(executions, s.Execution)
		if s.Build.Validate() != nil || !validDerivedScope(s.Execution) {
			return errors.New("invalid derived execution scope")
		}
		e := &epoch{scope: s, claim: Container{ID: s.Execution.Container.CanonicalID, StartedAt: &s.Execution.StartedAt, FinishedAt: s.Execution.EndedAt}}
		byID[e.claim.ID] = append(byID[e.claim.ID], e)
	}
	if err := build.ValidateScopes(executions); err != nil {
		return err
	}
	index := epochIndex{series: map[string][]epochBoundary{}}
	for id, epochs := range byID {
		index.ids = append(index.ids, id)
		index.series[id] = indexEpochs(epochs)
	}
	slices.Sort(index.ids)
	for _, a := range events {
		if a.Resolution != "MATCHED" {
			continue
		}
		s, ambiguous := index.match(a.Event.ContainerID, a.Event.At)
		if a.Event.ContainerID == "" || ambiguous || s == nil || s.Execution.ScopeID != a.ScopeID || s.Build.JobID != a.JobID {
			return errors.New("inconsistent matched scope claim")
		}
	}
	return nil
}

func validDerivedScope(s build.ExecutionScope) bool {
	if s.Validate() != nil || s.Role != role(s.RawRole) {
		return false
	}
	c := Capture{HostID: s.HostID, BootID: s.BootID}
	o := Container{ID: s.Container.CanonicalID, StartedAt: &s.StartedAt}
	return s.ScopeID == scopeID(c, o)
}

// CheckProcessLinks reuses the producer's exact linkage semantics on already
// correlated records. It does not replay container correlation without original
// capture bytes, infer missing parents or authenticate observed process IDs.
// Only one row is copied; no duplicate full event array is allocated.
func CheckProcessLinks(events []AttributedEvent) error {
	processes, conflicts := processIndex(events)
	notes := correlationNotes{gaps: map[evidence.GapCode]bool{}, counts: map[string]uint64{}}
	for _, actual := range events {
		expected := actual
		expected.ProcessObserved, expected.ParentObserved = false, false
		if expected.Event.Kind != SourceLoss && expected.Event.Kind != Unsupported {
			linkProcess(&expected, events, processes, conflicts, &notes)
		}
		if actual.ProcessObserved != expected.ProcessObserved || actual.ParentObserved != expected.ParentObserved {
			return errors.New("inconsistent process observation linkage")
		}
	}
	return nil
}
