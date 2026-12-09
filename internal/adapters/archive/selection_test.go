package archive

import (
	"slices"
	"testing"

	"github.com/rabiv-org/rabiv/internal/app/ingest"
)

func TestSelectionInventoryAndMetadataAmbiguity(t *testing.T) {
	r := Reader{Limits: Limits{Archive: 1 << 20, Entry: 1 << 18, Expanded: 1 << 19, Entries: 256, Ratio: 100}}
	data := zipBytes(t, []string{"dist/app-v2.bin", "dist/app-v1.bin", "dist/nested/other.bin", "claims/a.json", "claims/b.json"}, 0600, "content")
	q := ingest.Selection{Subjects: []string{"dist/app-*.bin", "dist/app-v1.bin", "missing/*.bin"}, Provenance: "claims/*.json"}
	c, err := r.ReadSelection(t.Context(), data, q)
	if err != nil || c.Selection.Validate() != nil || !c.Selection.InventoryComplete {
		t.Fatalf("valid inventory rejected: %+v %v", c.Selection, err)
	}
	if !slices.Equal(c.Selection.Resolved, []string{"dist/app-v1.bin", "dist/app-v2.bin"}) || !slices.Equal(c.Selection.Missing, []string{"missing/*.bin"}) {
		t.Fatal("glob resolution did not deduplicate/sort or lost a required selector")
	}
	if c.ProvenancePresent || len(c.ProvenanceCandidates) != 2 || len(c.Subjects) != 2 {
		t.Fatal("ambiguous metadata selected a first claim or contaminated subjects")
	}
	if c.Selection.Digest != q.Digest() || !c.Selection.Request.Equal(q) {
		t.Fatal("original request binding changed")
	}
}

func TestSelectionFailuresDoNotInventAbsence(t *testing.T) {
	r := Reader{Limits: Limits{Archive: 1 << 20, Entry: 1 << 18, Expanded: 1 << 19, Entries: 256, Ratio: 100}}
	q := ingest.Selection{Subjects: []string{"dist/*.bin"}, Provenance: "claim.json"}
	for _, data := range [][]byte{[]byte("malformed ZIP"), zipBytes(t, []string{"dist/a.bin", "../outside"}, 0600, "x")} {
		c, err := r.ReadSelection(t.Context(), data, q)
		if err == nil || c.Selection.InventoryComplete || len(c.Selection.Missing) != 0 || !c.Selection.Request.Equal(q) {
			t.Fatal("failed inventory presented as known missing evidence")
		}
	}
	for _, pattern := range []string{"../a", "/a", "dist/**", "dist/?.bin", "dist/[ab].bin", `dist\x`} {
		bad := q
		bad.Subjects = []string{pattern}
		if _, err := r.ReadSelection(t.Context(), zipBytes(t, []string{"dist/a.bin"}, 0600, "x"), bad); err == nil {
			t.Fatalf("unsupported selector accepted: %s", pattern)
		}
	}
	q.Subjects = []string{"claim.json"}
	if _, err := r.ReadSelection(t.Context(), zipBytes(t, []string{"claim.json"}, 0600, "x"), q); err == nil {
		t.Fatal("metadata/subject overlap accepted")
	}
}

func TestSelectionRejectsResolutionBudgetWithoutTruncation(t *testing.T) {
	r := Reader{Limits: Limits{Archive: 1 << 20, Entry: 1 << 18, Expanded: 1 << 19, Entries: 256, Ratio: 100}}
	names := make([]string, ingest.MaxSelectedNames+1)
	for i := range names {
		names[i] = string(rune('a'+i)) + ".bin"
	}
	c, err := r.ReadSelection(t.Context(), zipBytes(t, names, 0600, "x"), ingest.Selection{Subjects: []string{"*.bin"}})
	if err == nil || c.Selection.InventoryComplete || len(c.Subjects) != 0 || len(c.Selection.Resolved) != 0 {
		t.Fatal("resolution budget silently truncated a successful result")
	}
}
