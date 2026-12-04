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
