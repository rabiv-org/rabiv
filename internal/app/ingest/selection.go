package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

const (
	MaxSelectedNames  = 128
	MaxSelectionBytes = 64 << 10
)

var ErrSelection = errors.New("invalid bounded artifact selection")

// Selection is administrator-selected, not derived from provenance. Its digest
// binds the ordered original selectors and both metadata locators, including on
// failed processing. It is not the digest of an operational configuration file.
type Selection struct {
	Subjects   []string `json:"subjects"`
	Provenance string   `json:"provenance"`
	SBOM       string   `json:"sbom"`
}

// ValidSelector permits only component-local '*'. Other shell/glob operations
// are unsupported; '$' and Unicode are literal identity bytes, never expanded.
func ValidSelector(s string) bool {
	return ValidArchiveName(s) && !strings.ContainsAny(s, "?[]") && !strings.Contains(s, "**")
}

func ValidArchiveName(s string) bool {
	return s != "" && len(s) <= 4096 && utf8.ValidString(s) && !strings.ContainsAny(s, "\\\x00") && !path.IsAbs(s) && path.Clean(s) == s && s != "." && s != ".." && !strings.HasPrefix(s, "../") && (len(s) <= 1 || s[1] != ':')
}

func MatchesSelector(selector, name string) bool {
	matched, err := path.Match(selector, name)
	return err == nil && matched
}

func (s Selection) Validate() error {
	if len(s.Subjects) == 0 || len(s.Subjects) > MaxSelectedNames {
		return ErrSelection
	}
	seen := map[string]bool{}
	for _, pattern := range s.Subjects {
		if !ValidSelector(pattern) || seen[pattern] {
			return ErrSelection
		}
		seen[pattern] = true
	}
	for _, locator := range []string{s.Provenance, s.SBOM} {
		if locator != "" && !ValidSelector(locator) {
			return ErrSelection
		}
	}
	b, err := json.Marshal(s)
	if err != nil || len(b) > MaxSelectionBytes {
		return ErrSelection
	}
	return nil
}

func (s Selection) Digest() artifact.Digest {
	b, _ := json.Marshal(s) // Selection contains only JSON-encodable strings/slices.
	return acquire.Hash(b)
}

func (s Selection) Equal(other Selection) bool {
	return s.Provenance == other.Provenance && s.SBOM == other.SBOM && slices.Equal(s.Subjects, other.Subjects)
}

// SelectionResult describes a complete validated central-directory inspection,
// not independent proof of ZIP extraction or successful member reads. Unavailable
// inventory must not claim absent selectors or metadata.
type SelectionResult struct {
	Version           string          `json:"version"`
	Request           Selection       `json:"request"`
	Digest            artifact.Digest `json:"digest"`
	InventoryComplete bool            `json:"inventory_complete"`
	Resolved          []string        `json:"resolved"`
	Missing           []string        `json:"missing"`
	ProvenanceMatches []string        `json:"provenance_matches"`
	SBOMMatches       []string        `json:"sbom_matches"`
}

func NewSelectionResult(s Selection) SelectionResult {
	s.Subjects = slices.Clone(s.Subjects)
	return SelectionResult{Version: "archive-selection/v1", Request: s, Digest: s.Digest(), Resolved: []string{}, Missing: []string{}, ProvenanceMatches: []string{}, SBOMMatches: []string{}}
}

func (r SelectionResult) Validate() error {
	if r.Version != "archive-selection/v1" || r.Request.Validate() != nil || r.Digest != r.Request.Digest() {
		return ErrSelection
	}
	for _, names := range [][]string{r.Resolved, r.Missing, r.ProvenanceMatches, r.SBOMMatches} {
		if !validResolvedNames(names) || !r.InventoryComplete && len(names) != 0 {
			return ErrSelection
		}
	}
	if !r.InventoryComplete {
		return nil
	}
	return r.validateMatches()
}

func validResolvedNames(names []string) bool {
	if names == nil || len(names) > MaxSelectedNames || !slices.IsSorted(names) {
		return false
	}
	for i, name := range names {
		if !ValidArchiveName(name) || i > 0 && names[i-1] == name {
			return false
		}
	}
	b, err := json.Marshal(names)
	return err == nil && len(b) <= MaxSelectionBytes
}

func (r SelectionResult) validateMatches() error {
	missing := []string{}
	for _, selector := range r.Request.Subjects {
		if !slices.ContainsFunc(r.Resolved, func(name string) bool { return MatchesSelector(selector, name) }) {
			missing = append(missing, selector)
		}
	}
	slices.Sort(missing)
	if !slices.Equal(missing, r.Missing) {
		return ErrSelection
	}
	for _, name := range r.Resolved {
		if !slices.ContainsFunc(r.Request.Subjects, func(pattern string) bool { return MatchesSelector(pattern, name) }) || slices.Contains(r.ProvenanceMatches, name) || slices.Contains(r.SBOMMatches, name) {
			return ErrSelection
		}
	}
	for _, v := range []struct {
		pattern string
		names   []string
	}{{r.Request.Provenance, r.ProvenanceMatches}, {r.Request.SBOM, r.SBOMMatches}} {
		for _, name := range v.names {
			if v.pattern == "" || !MatchesSelector(v.pattern, name) {
				return ErrSelection
			}
		}
	}
	return nil
}

// SelectionArchive is consumed only inside Worker processing. Verifier never
// receives this parser or a raw-ZIP extraction operation.
type SelectionArchive interface {
	ReadSelection(context.Context, []byte, Selection) (Contents, error)
}

type selectedArchive struct {
	reader    SelectionArchive
	selection Selection
}

func (a selectedArchive) Read(ctx context.Context, data []byte, _ []string) (Contents, error) {
	c, err := a.reader.ReadSelection(ctx, data, a.selection)
	if c.Selection == nil {
		r := NewSelectionResult(a.selection)
		c.Selection = &r
	}
	if !c.Selection.Request.Equal(a.selection) || c.Selection.Validate() != nil {
		return Contents{}, ErrSelection
	}
	return c, err
}

// ProcessSelection shares the accepted processing implementation while adding
// bounded selector/locator resolution and full request binding. Legacy Process
// remains available for the Phase 3 exact-name acquisition interface.
func ProcessSelection(ctx context.Context, fetch acquire.Source, out acquire.Sink, archive SelectionArchive, scanner Scanner, parser ProvenanceParser, jobRef artifact.ObjectReference, id string, selection Selection, maxArchive, maxEntry, maxSBOM int64) (artifact.ObjectReference, error) {
	if selection.Validate() != nil || archive == nil {
		return artifact.ObjectReference{}, ErrSelection
	}
	return Process(ctx, fetch, out, selectedArchive{reader: archive, selection: selection}, scanner, parser, jobRef, id, selection.Subjects, maxArchive, maxEntry, maxSBOM)
}
