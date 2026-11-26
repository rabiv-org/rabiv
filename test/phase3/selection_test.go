package phase3_test

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"slices"
	"testing"
	"time"

	zipadapter "github.com/rabiv-org/rabiv/internal/adapters/archive"
	provadapter "github.com/rabiv-org/rabiv/internal/adapters/provenance"
	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/domain/build"
)

func selectionZIP(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, text := range map[string]string{"dist/app-v1": "subject bytes", "claims/a.json": "first raw claim", "claims/b.json": "different raw claim"} {
		f, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, text); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Controlled producer integration, not real GitLab acquisition or OS isolation.
func TestSelectedWorkerPreservesFullSuccessAndFailureRequest(t *testing.T) {
	for _, scenario := range []string{"ambiguous_provenance", "missing_selector", "invalid_archive"} {
		t.Run(scenario, func(t *testing.T) {
			data := selectionZIP(t)
			selection := ingest.Selection{Subjects: []string{"dist/app-*"}, Provenance: "claims/*.json"}
			if scenario == "missing_selector" {
				selection.Subjects = append(selection.Subjects, "missing/*")
			}
			if scenario == "invalid_archive" {
				data = []byte("not ZIP")
			}
			fetch, out := &channel{}, &channel{}
			identity := build.Identity{Provider: build.GitLab, Instance: "https://ci.example", ProjectID: "5", JobID: "27"}
			job, err := ingest.Fetch(t.Context(), ci{data}, fetch, "fetch", identity, time.Now().UTC(), 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			reader := zipadapter.Reader{Limits: zipadapter.Limits{Archive: 1 << 20, Entry: 1 << 18, Expanded: 1 << 19, Entries: 16, Ratio: 100}}
			ref, err := ingest.ProcessSelection(t.Context(), fetch, out, reader, scanner{}, provadapter.Parser{}, job, "worker", selection, 1<<20, 1<<18, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			b, err := out.Get(context.Background(), ref, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			result, err := ingest.DecodeWorker(b)
			if err != nil || result.Selection == nil || !result.Selection.Request.Equal(selection) || result.Selection.Digest != selection.Digest() || !result.JobRef.Equal(job) {
				t.Fatalf("full original request not retained: %+v %v", result, err)
			}
			if scenario == "invalid_archive" {
				if result.Failure == nil || result.Selection.InventoryComplete || len(result.Selection.Missing) != 0 {
					t.Fatal("unavailable archive became known absent evidence")
				}
				return
			}
			if result.Provenance != nil || result.ProvenanceRaw != nil || len(result.ProvenanceCandidates) != 2 || !slices.Contains(result.Issues, "PROVENANCE_AMBIGUOUS") {
				t.Fatal("ambiguous metadata was discarded or a claim was chosen")
			}
			for _, candidate := range result.ProvenanceCandidates {
				if _, err := out.Get(t.Context(), candidate.Reference, 1<<20); err != nil {
					t.Fatal("raw candidate was not pinned", err)
				}
			}
			if scenario == "missing_selector" && (result.Failure == nil || !slices.Equal(result.Selection.Missing, []string{"missing/*"}) || len(result.Subjects) != 1) {
				t.Fatal("known absence lost valid partial observations")
			}
			result.Selection.Request.Provenance = "other/*.json"
			if result.Validate() == nil {
				t.Fatal("locator mutation accepted without full request digest binding")
			}
		})
	}
}
