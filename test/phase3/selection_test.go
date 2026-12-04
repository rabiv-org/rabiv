package phase3_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"testing"
	"time"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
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

func TestFinalizeSelectionBindsFailedAndPartialInputs(t *testing.T) {
	for _, scenario := range []string{"success", "missing_subject", "invalid_archive", "scan_failure"} {
		t.Run(scenario, func(t *testing.T) {
			data := selectionZIP(t)
			q := ingest.Selection{Subjects: []string{"dist/*"}, Provenance: "claims/*.json"}
			if scenario == "missing_subject" {
				q.Subjects = append(q.Subjects, "absent/*")
			}
			if scenario == "invalid_archive" {
				data = []byte("invalid ZIP")
			}
			fetch, work, final := &channel{}, &channel{}, &channel{}
			id := build.Identity{Provider: build.GitLab, Instance: "https://ci.example", ProjectID: "5", JobID: "27"}
			at := time.Now().UTC()
			job, err := ingest.Fetch(t.Context(), ci{data}, fetch, "fetch", id, at, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			reader := zipadapter.Reader{Limits: zipadapter.Limits{Archive: 1 << 20, Entry: 1 << 18, Expanded: 1 << 19, Entries: 16, Ratio: 100}}
			wr, err := ingest.ProcessSelection(t.Context(), fetch, work, reader, scanner{failure: scenario == "scan_failure"}, provadapter.Parser{}, job, "work", q, 1<<20, 1<<18, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			request := ingest.FinalizeRequest{JobRef: job, WorkerRef: &wr, ManifestID: "manifest", WorkflowID: "flow", GroupID: "subjects", Subjects: q.Subjects, Selection: &q, At: at, MaxArchive: 1 << 20, MaxEntry: 1 << 18, MaxSBOM: 1 << 20}
			refs, err := ingest.FinalizeSelection(t.Context(), fetch, work, final, request)
			if err != nil {
				t.Fatal(err)
			}
			index, err := ingest.DecodeArtifactIndex(final.data[refs.Index.ID])
			if err != nil || !index.Manifest.Equal(refs.Manifest) || !index.JobRef.Equal(job) || !index.WorkerRef.Equal(wr) || !index.Selection.Request.Equal(q) {
				t.Fatalf("index lost full binding: %+v %v", index, err)
			}
			manifest, err := v1.DecodeArtifactManifest(final.data[refs.Manifest.ID])
			if err != nil || manifest.Build.Identity != id {
				t.Fatal("v1 manifest incompatible", err)
			}
			if scenario == "success" {
				if manifest.State != v1.Finalized || manifest.Payload == nil || manifest.Payload.SBOMRef == nil || !manifest.Payload.SBOMRef.Equal(*index.Metadata) {
					t.Fatal("successful index/manifest metadata binding lost")
				}
			} else if manifest.State != v1.Failed || manifest.Failure == nil || index.Failure == nil || *manifest.Failure != *index.Failure || manifest.Payload != nil {
				t.Fatal("failed producer hidden or partial group advertised as finalized")
			}
			if scenario == "missing_subject" || scenario == "scan_failure" {
				if len(index.Subjects) != 1 || index.Metadata == nil {
					t.Fatal("failed processing discarded independently readable partial evidence")
				}
				if _, err := final.Get(t.Context(), index.Subjects[0].Reference, 1<<18); err != nil {
					t.Fatal(err)
				}
			}
			wrong := q
			wrong.Provenance = "different/*.json"
			request.Selection = &wrong
			empty := &channel{}
			if _, err := ingest.FinalizeSelection(t.Context(), fetch, work, empty, request); err == nil || len(empty.data) != 0 {
				t.Fatal("foreign locator accepted, including on a producer failure")
			}
			var bundle ingest.SBOMBundle
			if json.Unmarshal(final.data[index.Metadata.ID], &bundle) != nil || bundle.Version != "sbom-bundle/v2" {
				t.Fatal("new internal index metadata missing")
			}
		})
	}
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
