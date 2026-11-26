package verify

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
	"github.com/rabiv-org/rabiv/internal/domain/provenance"
)

type assessmentSource map[string][]byte

func (s assessmentSource) Get(_ context.Context, ref artifact.ObjectReference, _ int64) ([]byte, error) {
	b, ok := s[ref.ID]
	if !ok {
		return nil, errors.New("missing fixture")
	}
	return b, nil // Deliberately does not hash: the application must check too.
}

func testReference(id string, b []byte) artifact.ObjectReference {
	return artifact.ObjectReference{ID: id, Digest: acquire.Hash(b)}
}

func TestSBOMValidatorFailureClassification(t *testing.T) {
	data := []byte("available bytes for controlled validator")
	ref := testReference("sbom", data)
	subject := artifact.Subject{Name: "dist/app", Digest: acquire.Hash([]byte("subject"))}
	for _, tc := range []struct {
		name string
		err  error
		want Status
	}{
		{"valid", nil, NoViolationObserved},
		{"invalid", &acquire.InputError{Code: v1.InvalidInput}, Violation},
		{"unsupported", &acquire.InputError{Code: v1.UnsupportedInput}, Violation},
		{"operational", &acquire.InputError{Code: v1.ProducerError}, AssessmentError},
		{"unexpected", errors.New("internal validator failure"), AssessmentError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := staticFacts{metadata: &ingest.SBOMBundle{SBOMs: []ingest.SBOMObject{{Subject: subject, Reference: ref}}}, sboms: map[string]sbomFact{}}
			checks := Checks{SBOM: func([]byte, artifact.Digest) error { return tc.err }}
			f.verifySBOMs(t.Context(), assessmentSource{ref.ID: data}, checks, Request{Limits: ReadLimits{SBOM: 1024}})
			if got := f.sboms[subject.Name].status; got != tc.want {
				t.Fatalf("validator failure classified as %s, want %s", got, tc.want)
			}
		})
	}
}

func TestReadObjectChecksUntrustedSourceContract(t *testing.T) {
	b := []byte("original")
	ref := testReference("object", b)
	for _, tc := range []struct {
		name  string
		body  []byte
		limit int64
	}{
		{"wrong_bytes", []byte("substitution"), 100},
		{"oversize", b, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := readObject(t.Context(), assessmentSource{ref.ID: tc.body}, ref, tc.limit); err == nil {
				t.Fatal("untrusted Source response bypassed verification")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := readObject(ctx, assessmentSource{ref.ID: b}, ref, 100); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation not preserved")
	}
}

func TestResolutionShapeRejectsContradictoryContainerClaims(t *testing.T) {
	for _, a := range []correlate.AttributedEvent{
		{Resolution: "NO_CONTAINER_ID", Event: correlate.Event{Kind: correlate.ProcessExec, ContainerID: "abcd"}},
		{Resolution: "AMBIGUOUS", Event: correlate.Event{Kind: correlate.ProcessExec}},
		{Resolution: "UNRESOLVED", Event: correlate.Event{Kind: correlate.ProcessExec}},
	} {
		if validResolution(a) {
			t.Errorf("contradictory resolution accepted: %+v", a)
		}
	}
}

func TestAssessmentAggregation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		statuses []Status
		problem  Status
		want     Status
	}{
		{"evaluated", []Status{NoViolationObserved}, "", NoViolationObserved},
		{"insufficient", []Status{NoViolationObserved, Inconclusive}, "", Inconclusive},
		{"error", []Status{NoViolationObserved, Inconclusive}, AssessmentError, AssessmentError},
		{"violation_survives", []Status{Violation, Inconclusive}, AssessmentError, Violation},
		{"no_applicable_rule", nil, "", Inconclusive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := Assessment{}
			for _, status := range tc.statuses {
				a.Rules = append(a.Rules, RuleResult{Type: policy.ProcessDeny, Applicable: true, Status: status})
			}
			if tc.problem != "" {
				a.Problems = []Problem{{Domain: "static", Status: tc.problem}}
			}
			a.aggregate()
			if a.Status != tc.want {
				t.Fatalf("got %s want %s", a.Status, tc.want)
			}
			if tc.problem != "" && !slices.ContainsFunc(a.Problems, func(p Problem) bool { return p.Status == tc.problem }) {
				t.Fatal("aggregation discarded independent error")
			}
		})
	}
}

func TestRuntimeAllRulesAreIndependent(t *testing.T) {
	p, err := policy.Decode([]byte(`{"schema_version":1,"id":"policy","version":"1","rules":[
{"id":"broad","type":"process.allow","parameters":{"executables":["/bin/tool","/bin/other"]}},
{"id":"narrow","type":"process.allow","parameters":{"executables":["/bin/other"]}},
{"id":"deny","type":"process.deny","parameters":{"executables":["/bin/tool"]}},
{"id":"net-allow","type":"network.tcp.allow","parameters":{"destinations":[{"cidr":"10.0.0.0/24","ports":[443]}]}},
{"id":"net-deny","type":"network.tcp.deny","parameters":{"destinations":[{"cidr":"10.0.0.1/32"}]}},
{"id":"file","type":"file.write_intent.deny","parameters":{"directories":["/protected"]}}
]}`))
	if err != nil {
		t.Fatal(err)
	}
	ref := testReference("runtime", []byte("verified runtime fixture"))
	rows := []correlate.AttributedEvent{
		{ScopeID: "scope", Event: correlate.Event{Kind: correlate.ProcessExec, Binary: "/bin/tool", At: time.Now().UTC()}},
		{ScopeID: "scope", Event: correlate.Event{Kind: correlate.TCPConnect, DestinationAddress: "::ffff:10.0.0.1", DestinationPort: 443, At: time.Now().UTC()}},
		{ScopeID: "scope", Event: correlate.Event{Kind: correlate.FileWriteIntent, FilePath: "/protected/child", WriteMask: 2, At: time.Now().UTC()}},
	}
	f := runtimeFacts{available: true, observed: true, summary: RuntimeSummary{Object: &ref}}
	for i := range rows {
		f.events = append(f.events, runtimeObservation{row: &rows[i], index: i})
	}
	want := map[string]Status{"broad": NoViolationObserved, "narrow": Violation, "deny": Violation, "net-allow": NoViolationObserved, "net-deny": Violation, "file": Violation}
	rules := p.Document().Rules
	for range 2 {
		budget := findingBudget{remaining: MaxFindingBytes}
		for _, rule := range rules {
			r := evaluateRuntime(t.Context(), rule, f, Request{}, &budget)
			if r.Status != want[rule.ID] || r.Evaluated != 1 {
				t.Fatalf("%s: %+v", rule.ID, r)
			}
			if r.Status == Violation && (len(r.Findings) != 1 || !r.Findings[0].Reference.Equal(ref) || r.Findings[0].ScopeID != "scope" || r.Findings[0].EventIndex == nil) {
				t.Fatal("finding lost exact event/object binding")
			}
		}
		slices.Reverse(rules)
	}
}

func TestRuntimeUnusableAndAbsentObservations(t *testing.T) {
	ref := testReference("runtime", nil)
	rule := policy.Rule{ID: "allow", Type: policy.ProcessAllow, Executables: []string{"/bin/tool"}}
	row := correlate.AttributedEvent{Event: correlate.Event{Kind: correlate.ProcessExec}}
	for _, tc := range []struct {
		name                               string
		available, observed, sensor, event bool
		want                               Status
	}{
		{"unknown_path", true, true, true, true, Inconclusive},
		{"unavailable", false, false, true, false, Inconclusive},
		{"zero_observations", true, false, true, false, Inconclusive},
		{"missing_sensor", true, true, false, false, Inconclusive},
		{"functioning_scope_other_events", true, true, true, false, NoViolationObserved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := runtimeFacts{available: tc.available, observed: tc.observed, summary: RuntimeSummary{Object: &ref}}
			if tc.event {
				f.events = []runtimeObservation{{row: &row}}
			}
			q := Request{}
			if tc.sensor {
				q.Sensors = []correlate.EventKind{correlate.ProcessExec}
			}
			budget := findingBudget{remaining: MaxFindingBytes}
			r := evaluateRuntime(t.Context(), rule, f, q, &budget)
			if r.Status != tc.want || len(r.Findings) != 0 {
				t.Fatalf("unusable/absent input promoted: %+v", r)
			}
		})
	}
}

func TestRuntimeCancellationLeavesRuleExplicitlyUnevaluated(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	ref := testReference("runtime", nil)
	row := correlate.AttributedEvent{Event: correlate.Event{Kind: correlate.ProcessExec, Binary: "/bin/tool"}}
	f := runtimeFacts{available: true, observed: true, summary: RuntimeSummary{Object: &ref}, events: []runtimeObservation{{row: &row}}}
	budget := findingBudget{remaining: MaxFindingBytes}
	r := evaluateRuntime(ctx, policy.Rule{ID: "rule", Type: policy.ProcessDeny, Executables: []string{"/bin/tool"}}, f, Request{}, &budget)
	if r.Status != AssessmentError || r.Evaluated != 0 || !slices.Contains(r.Reasons, "EVALUATION_CANCELED") {
		t.Fatalf("canceled work not explicit: %+v", r)
	}
}

func TestAssessmentRequestRejectsInvalidTrustedConfiguration(t *testing.T) {
	p, err := policy.Decode([]byte(`{"schema_version":1,"id":"p","version":"1","rules":[{"id":"r","type":"process.deny","parameters":{"executables":["/bin/tool"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		alter func(*Request)
	}{
		{"session_id", func(q *Request) { q.SessionID = "../invalid" }},
		{"time", func(q *Request) { q.RecordedAt = time.Time{} }},
		{"object_ceiling", func(q *Request) { q.Limits.Runtime = acquire.MaxObjectBytes + 1 }},
		{"scanner_ceiling", func(q *Request) { q.Limits.SBOM = 64<<20 + 1 }},
		{"duplicate_role", func(q *Request) { q.Roles = []build.ContainerRole{build.RoleBuild, build.RoleBuild} }},
		{"duplicate_sensor", func(q *Request) { q.Sensors = []correlate.EventKind{correlate.ProcessExec, correlate.ProcessExec} }},
		{"unsupported_sensor", func(q *Request) { q.Sensors = []correlate.EventKind{correlate.Unsupported} }},
		{"static_without_selection", func(q *Request) { q.StaticApplicable = true }},
		{"context_size", func(q *Request) { q.Build.Source.Ref = string(make([]byte, correlate.MaxContextBytes+1)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, q := runtimeBindingFixture(t)
			q.SessionID, q.WorkflowID, q.AssessmentID = "session", "workflow", "assessment"
			q.RecordedAt = time.Now().UTC()
			q.Limits = q.Limits.defaults()
			tc.alter(&q)
			if _, err := Assess(t.Context(), Sources{}, Checks{}, q, p); !errors.Is(err, ErrAssessmentRequest) {
				t.Fatalf("invalid trusted request not rejected before reads: %v", err)
			}
		})
	}
}

func TestAdvertisedProvenanceCannotExistWithoutMatchingRawObject(t *testing.T) {
	ref := testReference("raw", nil)
	m := &v1.ArtifactManifest{Payload: &v1.ArtifactPayload{Provenance: &provenance.Reference{Reference: ref}}}
	if advertisedRawBinding(m, ingest.SBOMBundle{}) {
		t.Fatal("advertised projection substituted known absence for missing raw claim")
	}
	other := ref
	other.ID = "other"
	if advertisedRawBinding(m, ingest.SBOMBundle{ProvenanceRaw: &other}) || !advertisedRawBinding(m, ingest.SBOMBundle{ProvenanceRaw: &ref}) {
		t.Fatal("raw reference equality not enforced")
	}
}

func TestInvalidInspectionCannotSupplyReportDetailsOrFindings(t *testing.T) {
	data := []byte("raw fixture")
	ref := testReference("raw", data)
	f := staticFacts{index: &ingest.ArtifactIndex{}, metadata: &ingest.SBOMBundle{ProvenanceRaw: &ref}, manifest: &v1.ArtifactManifest{}}
	checks := Checks{Provenance: func([]byte, artifact.ObjectReference) provenance.Inspection {
		return provenance.Inspection{Profile: "unexpected", Issues: []string{"unvalidated external detail"}}
	}}
	f.verifyProvenance(t.Context(), assessmentSource{ref.ID: data}, checks, Request{})
	if f.provState != "ERROR" || len(f.provenance.Issues) != 0 || f.provenance.Claim != nil || len(f.problems) != 1 {
		t.Fatal("invalid parser result escaped the inspection boundary")
	}
}
