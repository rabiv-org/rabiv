package verify

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
	"github.com/rabiv-org/rabiv/internal/domain/provenance"
)

func encodedTestSize(t *testing.T, v any) int {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return len(b)
}

func TestFindingBudgetUsesActualEncodingAndPreservesOutcome(t *testing.T) {
	f := Finding{Reference: testReference("object", nil), Value: strings.Repeat("<>&\u2028", 20)}
	n := encodedTestSize(t, f)
	for _, delta := range []int{-1, 0, 1} {
		budget := findingBudget{remaining: n + delta}
		r := RuleResult{Status: Violation}
		budget.add(&r, f)
		if (len(r.Findings) == 1) != (delta >= 0) || budget.remaining < 0 || r.Status != Violation {
			t.Fatalf("incorrect encoded admission: %+v budget=%+v", r, budget)
		}
	}
	budget := findingBudget{remaining: MaxFindingBytes}
	r := RuleResult{Status: Violation}
	for range MaxFindingsPerRule + 1 {
		budget.add(&r, Finding{Reference: f.Reference})
	}
	if len(r.Findings) != MaxFindingsPerRule || r.Omitted != 1 || r.Status != Violation {
		t.Fatal("per-rule detail exhaustion changed the finding verdict")
	}
	budget = findingBudget{remaining: 1}
	r = RuleResult{Status: Violation}
	budget.add(&r, f)
	budget.add(&r, Finding{Reference: f.Reference})
	if r.Omitted != 2 || budget.remaining != 0 || len(r.Findings) != 0 {
		t.Fatal("exhausted global detail budget silently resumed or hid omissions")
	}
}

// This deliberately combines mutually exclusive failure paths. Variable-size
// arrays use their encoder-checked upstream ceilings; each fixed row maximizes
// the actual Go representation. The budgets cover up to 40 reason codes per
// rule, four refs per rule and four per-name problem lists (subject reads,
// generated SBOMs, provenance candidates and supplied SBOMs), plus 64 fixed
// problems. New fields and problem/reason codes must fit these budgets.
func TestAssessmentWorstCaseEncodingFits(t *testing.T) {
	id := strings.Repeat("z", 128)
	ref := testReference(id, nil)
	clock := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	job := build.Context{Identity: build.Identity{Provider: build.GitLab, Instance: "https://ci.example", ProjectID: "1", JobID: "1"}, PipelineID: "1", Source: &build.SourceRevision{RepositoryURI: "https://ci.example/project", CommitSHA: strings.Repeat("a", 40), Ref: "x"}}
	job.Source.Ref = strings.Repeat("x", int(correlate.MaxContextBytes)-encodedTestSize(t, job)+1)
	var targetBudget correlate.TargetBudget
	if job.ValidateComplete() != nil || targetBudget.Add(job) != nil || encodedTestSize(t, job) != int(correlate.MaxContextBytes) {
		t.Fatal("context fixture failed to reach supported encoded bound")
	}
	selection := ingest.Selection{Provenance: "provenance.json", SBOM: "supplied.json"}
	for i := range ingest.MaxSelectedNames {
		candidate := "dist/" + strings.Repeat("<", 900) + strings.Repeat("x", i) + "*"
		next := selection
		next.Subjects = append(slices.Clone(selection.Subjects), candidate)
		if encodedTestSize(t, next) > ingest.MaxSelectionBytes {
			break
		}
		selection = next
	}
	if selection.Validate() != nil {
		t.Fatal("invalid worst-case selection")
	}
	q := Request{SessionID: id, AssessmentID: id, WorkflowID: id, Build: job, HostID: id, BootID: id, RecordedAt: clock, Selection: &selection, EvidenceRef: &ref, ArtifactRef: &ref, IndexRef: &ref}
	q.JobWindow = &evidence.ObservationWindow{From: clock, Until: clock}
	q.Roles = []build.ContainerRole{build.RoleBuild, build.RoleService, build.RoleCacheInit, build.RolePredefined, build.RoleUnknown}
	q.Sensors = []correlate.EventKind{correlate.ProcessExec, correlate.ProcessExit, correlate.FileWriteIntent, correlate.TCPConnect}
	a := newAssessment(q, policy.Pinned{}, runtimeFacts{})
	a.Policy = policy.Reference{ID: id, Version: id, Digest: ref.Digest}
	a.Status, a.RuntimeStatus, a.StaticStatus = NoViolationObserved, NoViolationObserved, NoViolationObserved
	a.Origin, a.ProvenanceState = provenance.OriginUnauthenticated, "NOT_APPLICABLE"
	complete, count := false, uint64(math.MaxUint64)
	a.ProfileComplete, a.InventoryComplete = &complete, &complete
	for range 7 {
		a.ProvenanceIssues = append(a.ProvenanceIssues, strings.Repeat("z", 64))
	}
	a.Runtime.Coverage, a.Runtime.Window, a.Runtime.Object = evidence.CoverageClaimedComplete, q.JobWindow, &ref
	a.Runtime.LocalDropped, a.Runtime.OmittedLoss, a.Runtime.OmittedScopes = &count, count, count
	for _, code := range []evidence.GapCode{evidence.TruncatedRecord, evidence.UnresolvedScope, evidence.AmbiguousScope, evidence.ScopeMetadataUnavailable, evidence.ObservationInterrupted} {
		a.Runtime.Gaps = append(a.Runtime.Gaps, evidence.Gap{Code: code})
	}
	a.ResolvedSubjects = slices.Clone(selection.Subjects)
	a.MissingSelectors = slices.Clone(selection.Subjects)
	for range (64 << 10) / (len(id) + 3) {
		a.Runtime.ScopeIDs = append(a.Runtime.ScopeIDs, id)
	}
	for range 256 {
		a.Runtime.SourceLoss = append(a.Runtime.SourceLoss, SourceLossReport{EventIndex: correlate.MaxCaptureRecords, Source: id, At: clock, Count: math.MaxUint64})
	}
	for range 64 + 4*ingest.MaxSelectedNames {
		a.Problems = append(a.Problems, Problem{Domain: "assessment", Status: NoViolationObserved, Code: strings.Repeat("z", 64), Reference: &ref})
	}
	index := MaxCheckpointRecords - 1
	for range MaxCheckpointAlerts {
		a.Reconciliations = append(a.Reconciliations, AlertReconciliation{AlertID: id, State: "UNRESOLVED", CheckpointRef: ref, FinalRuntimeRef: &ref, EventIndex: &index, ScopeID: id, Code: strings.Repeat("z", 64)})
	}
	budget := findingBudget{remaining: MaxFindingBytes}
	findingBytes := 0
	for range policy.MaxRules {
		r := RuleResult{ID: id, Type: policy.ArtifactDigest, Applicable: true, Status: NoViolationObserved, Omitted: math.MaxUint64, Evaluated: math.MaxUint64, References: []artifact.ObjectReference{ref, ref, ref, ref}}
		for range 40 {
			r.Reasons = append(r.Reasons, strings.Repeat("z", 64))
		}
		for range MaxFindingsPerRule {
			budget.add(&r, Finding{Reference: ref, Value: strings.Repeat("<>&\u2028", 100)})
		}
		if len(r.Findings) != 0 {
			findingBytes += encodedTestSize(t, r.Findings) - 2 - (len(r.Findings) - 1)
		}
		a.Rules = append(a.Rules, r)
	}
	// The test builds arrays just below their byte ceiling. Account conservatively
	// for their remaining slack instead of assuming exact ASCII string lengths.
	slack := 5*(64<<10) - encodedTestSize(t, job) - encodedTestSize(t, selection) - encodedTestSize(t, a.ResolvedSubjects) - encodedTestSize(t, a.MissingSelectors) - encodedTestSize(t, a.Runtime.ScopeIDs)
	n := encodedTestSize(t, a)
	// Admissions close on the first over-budget row, so remaining can be zero
	// before the encoded finding bodies have consumed the full byte allowance.
	findingSlack := MaxFindingBytes - findingBytes
	bound := n + slack + findingSlack + policy.MaxRules*MaxFindingsPerRule
	if slack < 0 || findingSlack < 0 || bound > MaxAssessmentBytes {
		t.Fatalf("assessment bound exceeded: encoded=%d bound=%d metadata slack=%d finding slack=%d", n, bound, slack, findingSlack)
	}
	w := &assessmentCounter{}
	if err := jsonv2.MarshalWrite(w, a, json.DefaultOptionsV1()); err != nil || w.used != n {
		t.Fatalf("streamed encoder mismatch: used=%d expected=%d err=%v", w.used, n, err)
	}
	t.Logf("conservative assessment bound=%d <= %d bytes; observed Go encoding=%d", bound, MaxAssessmentBytes, n)
}

func TestAssessmentCounterBoundary(t *testing.T) {
	w := &assessmentCounter{used: MaxAssessmentBytes - 1}
	if _, err := w.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("x")); err == nil || w.used != MaxAssessmentBytes {
		t.Fatal("serialization ceiling or accounting weakened")
	}
}
