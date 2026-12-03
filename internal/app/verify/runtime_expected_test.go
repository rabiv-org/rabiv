package verify

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

// runtimeAssessmentSource encodes the producer record and manifest exactly as
// the verifier reads them, without inventing a capture replay.
func runtimeAssessmentSource(t *testing.T, q *Request) assessmentSource {
	t.Helper()
	r, b, fixture := runtimeBindingFixture(t)
	record, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	recordRef := testReference("runtime", record)
	b.Reference = recordRef
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	manifest, err := json.Marshal(v1.EvidenceManifest{
		ManifestHeader: v1.ManifestHeader{SchemaVersion: v1.SchemaVersion, Kind: v1.KindEvidenceManifest, ManifestID: "evidence", WorkflowID: "workflow", Build: fixture.Build, RecordedAt: at, State: v1.Finalized},
		Payload:        &b,
	})
	if err != nil {
		t.Fatal(err)
	}
	manifestRef := testReference("evidence", manifest)
	fixture.SessionID, fixture.WorkflowID, fixture.AssessmentID = "session", "workflow", "assessment"
	fixture.RecordedAt = at
	fixture.EvidenceRef = &manifestRef
	*q = fixture
	return assessmentSource{"runtime": record, "evidence": manifest}
}

// Missing trusted host/boot or an incomplete expected build context must make
// the observation inconclusive rather than silently pass every runtime rule.
func TestExpectedMetadataUnavailableCannotProduceCleanRuntimeResult(t *testing.T) {
	p, err := policy.Decode([]byte(`{"schema_version":1,"id":"p","version":"1","rules":[{"id":"deny","type":"process.deny","parameters":{"executables":["/usr/bin/forbidden"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		code  string
		alter func(*Request)
	}{
		{"host_boot", "EXPECTED_HOST_BOOT_UNAVAILABLE", func(q *Request) { q.HostID = "" }},
		{"build_context", "EXPECTED_BUILD_CONTEXT_INCOMPLETE", func(q *Request) { q.Build.PipelineID = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var q Request
			source := runtimeAssessmentSource(t, &q)
			tc.alter(&q)
			a, err := Assess(t.Context(), Sources{Runtime: source}, Checks{}, q, p)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(a.Problems, func(problem Problem) bool { return problem.Code == tc.code && problem.Status == Inconclusive }) {
				t.Fatalf("missing expected metadata not reported: %+v", a.Problems)
			}
			if a.Status != Inconclusive {
				t.Fatalf("incomplete expected metadata produced %s, want INCONCLUSIVE", a.Status)
			}
			for _, rule := range a.Rules {
				if rule.Applicable && rule.Status != Inconclusive {
					t.Fatalf("runtime rule escaped expected-metadata uncertainty: %+v", rule)
				}
			}
		})
	}
}
