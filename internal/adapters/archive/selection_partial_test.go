package archive

import (
	"archive/zip"
	"bytes"
	"slices"
	"testing"

	"github.com/rabiv-org/rabiv/internal/app/ingest"
)

// zipStoreEntries preserves each body byte-for-byte so a test can corrupt one
// member's stored CRC without rewriting the archive.
func zipStoreEntries(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for name, body := range entries {
		f, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// corruptSecondMatch flips a byte in the stored body of the lexicographically
// second selected member so archive/zip reports a CRC mismatch only after the
// first member has already been read successfully.
func corruptSecondMatch(t *testing.T, data []byte, body []byte) []byte {
	t.Helper()
	i := bytes.Index(data, body)
	if i < 0 {
		t.Fatal("test fixture failed to locate the second member body")
	}
	data[i+2] ^= 1
	return data
}

// An ambiguous provenance locator with a later member read failure must retain
// both matched names as candidates and must not promote the one member that was
// read successfully into the single authoritative raw claim.
func TestAmbiguousProvenanceReadFailureKeepsCandidates(t *testing.T) {
	r := Reader{Limits: Limits{Archive: 1 << 20, Entry: 1 << 18, Expanded: 1 << 19, Entries: 32, Ratio: 100}}
	second := []byte("second provenance claim")
	data := zipStoreEntries(t, map[string][]byte{
		"dist/app.bin":  []byte("artifact bytes"),
		"claims/a.json": []byte("first provenance claim"),
		"claims/b.json": second,
	})
	data = corruptSecondMatch(t, data, second)

	c, err := r.ReadSelection(t.Context(), data, ingest.Selection{Subjects: []string{"dist/app.bin"}, Provenance: "claims/*.json"})
	if err == nil {
		t.Fatal("corrupt selected provenance member was accepted")
	}
	if c.ProvenancePresent || c.Provenance != nil || len(c.ProvenanceCandidates) != 1 {
		t.Fatalf("partial provenance read promoted a raw claim: present=%t candidates=%d", c.ProvenancePresent, len(c.ProvenanceCandidates))
	}
	if c.Selection == nil || !c.Selection.InventoryComplete || !slices.Equal(c.Selection.ProvenanceMatches, []string{"claims/a.json", "claims/b.json"}) {
		t.Fatalf("complete ambiguous inventory lost: %+v", c.Selection)
	}
}

// The SBOM locator follows the same rule: a later CRC failure cannot turn an
// already-ambiguous match set into one authoritative existing SBOM. Doing so
// also makes the worker reject its own result instead of retaining the partial
// subjects as a failed producer outcome.
func TestAmbiguousSBOMReadFailureDoesNotPromoteSingleCandidate(t *testing.T) {
	r := Reader{Limits: Limits{Archive: 1 << 20, Entry: 1 << 18, Expanded: 1 << 19, Entries: 32, Ratio: 100}}
	second := []byte("second supplied SBOM")
	data := zipStoreEntries(t, map[string][]byte{
		"dist/app.bin": []byte("artifact bytes"),
		"sbom/a.json":  []byte("first supplied SBOM"),
		"sbom/b.json":  second,
	})
	data = corruptSecondMatch(t, data, second)

	c, err := r.ReadSelection(t.Context(), data, ingest.Selection{Subjects: []string{"dist/app.bin"}, SBOM: "sbom/*.json"})
	if err == nil {
		t.Fatal("corrupt selected SBOM member was accepted")
	}
	if c.Selection == nil || !c.Selection.InventoryComplete || !slices.Equal(c.Selection.SBOMMatches, []string{"sbom/a.json", "sbom/b.json"}) {
		t.Fatalf("complete ambiguous inventory lost: %+v", c.Selection)
	}
	if c.SBOMPresent {
		t.Fatalf("ambiguous SBOM locator collapsed into one existing SBOM after a partial read: candidates=%d", len(c.SBOMCandidates))
	}
}
