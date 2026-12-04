package ingest

import (
	"context"
	"errors"
	"testing"
)

type foreignSelection struct{}

func (foreignSelection) ReadSelection(context.Context, []byte, Selection) (Contents, error) {
	wrong := NewSelectionResult(Selection{Subjects: []string{"other/*"}, Provenance: "other.json"})
	return Contents{Selection: &wrong}, nil
}

func TestForeignInspectionCannotBecomeLegacyFailureACK(t *testing.T) {
	fetch, job, _ := fetchedFixture(t)
	out := &memory{}
	ref, err := ProcessSelection(t.Context(), fetch, out, foreignSelection{}, nil, nil, job, "worker", Selection{Subjects: []string{"dist/*"}, Provenance: "claims/*.json"}, 1024, 1024, 1024)
	if !errors.Is(err, ErrSelection) || ref.ID != "" || len(out.data) != 0 {
		t.Fatalf("unbound inspection became acknowledged producer output: ref=%+v error=%v", ref, err)
	}
}

func TestSelectedProvenanceAbsenceNeedsCompleteInventoryAndLocator(t *testing.T) {
	for _, tc := range []struct {
		name     string
		complete bool
		locator  string
		matches  []string
		want     string
	}{
		{"not_inspected", false, "claim.json", nil, ""},
		{"not_configured", true, "", nil, ""},
		{"known_absent", true, "claim.json", nil, "PROVENANCE_MISSING"},
		{"read_failed", true, "claim.json", []string{"claim.json"}, ""},
		{"ambiguous", true, "claims/*.json", []string{"claims/a.json", "claims/b.json"}, "PROVENANCE_AMBIGUOUS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := WorkerResult{Selection: &SelectionResult{InventoryComplete: tc.complete, Request: Selection{Provenance: tc.locator}, ProvenanceMatches: tc.matches}}
			if got := r.unavailableProvenanceIssue(); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}
