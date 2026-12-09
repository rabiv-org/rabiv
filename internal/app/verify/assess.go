package verify

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"

	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
	"github.com/rabiv-org/rabiv/internal/domain/provenance"
)

// Assess verifies explicit committed inputs before evaluating all applicable
// rules. Input/producer failures are retained in a useful assessment; invalid
// trusted requests/policies are invocation errors. No publication operation exists.
func Assess(ctx context.Context, sources Sources, checks Checks, request Request, pinned policy.Pinned) (Assessment, error) {
	q := request.snapshot()
	q.Limits = q.Limits.defaults()
	if q.validate(pinned) != nil || q.StaticApplicable && (checks.Provenance == nil || checks.SBOM == nil) {
		return Assessment{}, ErrAssessmentRequest
	}
	runtime := verifyRuntime(ctx, sources.Runtime, q)
	static := verifyStatic(ctx, sources.Static, checks, q)
	bindManifestContexts(&runtime, &static, q)
	a := newAssessment(q, pinned, runtime)
	a.Problems = append(a.Problems, runtime.problems...)
	a.Problems = append(a.Problems, static.problems...)
	a.ProvenanceState = static.provState
	a.ProvenanceIssues = append([]string{}, static.provenance.Issues...)
	if !static.applicable {
		a.ProvenanceState = "NOT_APPLICABLE"
	}
	if static.provState == "AVAILABLE" {
		complete := static.provenance.Complete
		a.ProfileComplete = &complete
	}
	if static.index != nil {
		complete := static.index.Selection.InventoryComplete
		a.InventoryComplete = &complete
		a.ResolvedSubjects = slices.Clone(static.index.Selection.Resolved)
		a.MissingSelectors = slices.Clone(static.index.Selection.Missing)
	}
	if static.provState == "AVAILABLE" || static.provState == "AMBIGUOUS" {
		a.Origin = provenance.OriginUnauthenticated
	}
	budget := findingBudget{remaining: MaxFindingBytes}
	for _, rule := range pinned.Document().Rules {
		var result RuleResult
		switch {
		case ctx.Err() != nil && (rule.Type.Runtime() || q.StaticApplicable):
			result = newRuleResult(rule, true, nil)
			result.note(AssessmentError, "EVALUATION_CANCELED")
		case rule.Type.Runtime():
			result = evaluateRuntime(ctx, rule, runtime, q, &budget)
		default:
			result = evaluateStatic(rule, static, q, &budget)
		}
		a.Rules = append(a.Rules, result)
	}
	a.aggregate()
	a.Reconciliations = reconcileRuntimeAlerts(ctx, runtime, q, pinned)
	if err := jsonv2.MarshalWrite(&assessmentCounter{}, a, json.DefaultOptionsV1()); err != nil {
		return a, errors.New("assessment serialization budget exceeded")
	}
	return a, nil
}

func bindManifestContexts(runtime *runtimeFacts, static *staticFacts, q Request) {
	// Matching a request with unknown fields does not imply that the two
	// manifests agree. Neither producer resolves a known contradiction.
	if runtime.manifestBuild == nil || static.manifest == nil || runtime.manifestBuild.Consistent(static.manifest.Build) {
		return
	}
	const code = "MANIFEST_BUILD_CONTEXT_CONFLICT"
	runtime.available = false
	static.base = AssessmentError
	runtime.problem(AssessmentError, code, q.EvidenceRef)
	static.problem(AssessmentError, code, q.ArtifactRef)
}

func newAssessment(q Request, p policy.Pinned, f runtimeFacts) Assessment {
	a := Assessment{
		SchemaVersion: "assessment/v1", SessionID: q.SessionID, WorkflowID: q.WorkflowID, AssessmentID: q.AssessmentID,
		Build: q.Build, HostID: q.HostID, BootID: q.BootID, RecordedAt: q.RecordedAt, JobWindow: q.JobWindow,
		Policy: p.Reference(), Selection: q.Selection, ResolvedSubjects: []string{}, MissingSelectors: []string{},
		EvidenceRef: q.EvidenceRef, ArtifactRef: q.ArtifactRef, IndexRef: q.IndexRef,
		Profile: provenance.SupportedProfile, Origin: provenance.OriginNotChecked,
		Roles: q.Roles, Sensors: q.Sensors, Runtime: f.summary, StaticApplies: q.StaticApplicable,
		Rules: []RuleResult{}, Problems: []Problem{},
		Limitations: []string{
			"OBSERVE_ONLY_NO_RELEASE_AUTHORITY", "COVERAGE_AND_PRODUCER_AUTHENTICITY_NOT_ESTABLISHED",
			"ORIGINAL_CAPTURE_NOT_INDEPENDENTLY_REPLAYED", "ZIP_SELECTION_IS_A_WORKER_CLAIM",
			"PROVENANCE_UNAUTHENTICATED_NO_SLSA_LEVEL", "SBOM_PACKAGE_COVERAGE_NOT_VERIFIED",
			"FILE_INTENT_AND_TCP_ATTEMPT_NOT_COMPLETED_EFFECTS",
		},
	}
	if q.Selection != nil {
		digest := q.Selection.Digest()
		a.SelectionHash = &digest
	}
	return a
}

func (a *Assessment) aggregate() {
	applicable := false
	for _, r := range a.Rules {
		if !r.Applicable {
			continue
		}
		applicable = true
		a.Status = combine(a.Status, r.Status)
		if r.Type.Runtime() {
			a.RuntimeStatus = combine(a.RuntimeStatus, r.Status)
		} else {
			a.StaticStatus = combine(a.StaticStatus, r.Status)
		}
	}
	if !applicable {
		a.Problems = append(a.Problems, Problem{Domain: "assessment", Status: Inconclusive, Code: "NO_APPLICABLE_RULE"})
	}
	for _, p := range a.Problems {
		a.Status = combine(a.Status, p.Status)
		switch p.Domain {
		case "runtime":
			a.RuntimeStatus = combine(a.RuntimeStatus, p.Status)
		case "static":
			a.StaticStatus = combine(a.StaticStatus, p.Status)
		}
	}
	if a.Status == "" {
		a.Status = Inconclusive
	}
}

func (q Request) snapshot() Request {
	q.CheckpointAlerts = cloneAlerts(q.CheckpointAlerts)
	q.CheckpointPrefixes = slices.Clone(q.CheckpointPrefixes)
	q.Roles = slices.Clone(q.Roles)
	if len(q.Roles) == 0 {
		q.Roles = []build.ContainerRole{build.RoleBuild}
	}
	q.Sensors = append([]correlate.EventKind{}, q.Sensors...)
	if q.Selection != nil {
		s := *q.Selection
		s.Subjects = slices.Clone(s.Subjects)
		q.Selection = &s
	}
	if q.Build.Source != nil {
		s := *q.Build.Source
		q.Build.Source = &s
	}
	if q.JobWindow != nil {
		w := *q.JobWindow
		q.JobWindow = &w
	}
	for _, ref := range []**artifact.ObjectReference{&q.EvidenceRef, &q.ArtifactRef, &q.IndexRef, &q.JobRef} {
		if *ref != nil {
			r := **ref
			*ref = &r
		}
	}
	return q
}

type assessmentCounter struct{ used int }

func (w *assessmentCounter) Write(b []byte) (int, error) {
	if len(b) > MaxAssessmentBytes-w.used {
		return 0, errors.New("assessment byte limit")
	}
	w.used += len(b)
	return len(b), nil
}

func newRuleResult(r policy.Rule, applicable bool, refs []artifact.ObjectReference) RuleResult {
	return RuleResult{ID: r.ID, Type: r.Type, Applicable: applicable, References: slices.Clone(refs), Reasons: []string{}, Findings: []Finding{}}
}
