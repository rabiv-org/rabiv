package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"slices"

	"github.com/rabiv-org/rabiv/internal/app/ingest"
)

// ReadSelection reuses the complete ZIP safety inventory. Missing selectors and
// ambiguous metadata remain explicit inspection facts; neither selects a first
// match nor invents absence after an input/limit/CRC failure.
func (r Reader) ReadSelection(ctx context.Context, data []byte, q ingest.Selection) (ingest.Contents, error) {
	selection := ingest.NewSelectionResult(q)
	c := ingest.Contents{Subjects: []ingest.SubjectBytes{}, Selection: &selection}
	if q.Validate() != nil || r.Limits.validate(int64(len(data))) != nil {
		return c, ErrArchive
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) > r.Limits.Entries {
		return c, ErrArchive
	}
	seen, err := indexMembers(ctx, z.File, r.Limits, len(data))
	if err != nil {
		return c, err
	}
	selection, err = resolveSelection(ctx, q, seen)
	if err != nil {
		return c, err
	}
	for _, name := range selection.Resolved {
		b, e := r.readMember(seen[name])
		if e != nil {
			return c, e
		}
		c.Subjects = append(c.Subjects, ingest.SubjectBytes{Name: name, Bytes: b})
	}
	c.ProvenanceCandidates, err = r.readLocated(seen, selection.ProvenanceMatches, 1<<20)
	if err != nil {
		return c, err
	}
	if len(selection.ProvenanceMatches) == 1 {
		c.ProvenancePresent, c.Provenance = true, c.ProvenanceCandidates[0].Bytes
	}
	c.SBOMCandidates, err = r.readLocated(seen, selection.SBOMMatches, r.Limits.Entry)
	// Inventory determines uniqueness even when only some matches were readable.
	if err == nil && len(selection.SBOMMatches) == 1 {
		c.SBOMPresent, c.ExistingSBOM = true, c.SBOMCandidates[0].Bytes
	}
	return c, err
}

func resolveSelection(ctx context.Context, q ingest.Selection, inventory map[string]*zip.File) (ingest.SelectionResult, error) {
	r := ingest.NewSelectionResult(q)
	selected := map[string]bool{}
	for _, pattern := range q.Subjects {
		names, err := matchingMembers(ctx, inventory, pattern)
		if err != nil {
			return ingest.NewSelectionResult(q), err
		}
		if len(names) == 0 {
			r.Missing = append(r.Missing, pattern)
		}
		for _, name := range names {
			selected[name] = true
		}
		if len(selected) > ingest.MaxSelectedNames {
			return ingest.NewSelectionResult(q), ErrArchive
		}
	}
	for name := range selected {
		r.Resolved = append(r.Resolved, name)
	}
	var err error
	r.ProvenanceMatches, err = matchingMembers(ctx, inventory, q.Provenance)
	if err != nil {
		return ingest.NewSelectionResult(q), err
	}
	r.SBOMMatches, err = matchingMembers(ctx, inventory, q.SBOM)
	if err != nil {
		return ingest.NewSelectionResult(q), err
	}
	slices.Sort(r.Resolved)
	slices.Sort(r.Missing)
	r.InventoryComplete = true
	if r.Validate() != nil {
		return ingest.NewSelectionResult(q), ErrArchive
	}
	return r, nil
}

func matchingMembers(ctx context.Context, inventory map[string]*zip.File, pattern string) ([]string, error) {
	names := []string{}
	if pattern == "" {
		return names, nil
	}
	for name, file := range inventory {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !file.FileInfo().IsDir() && ingest.MatchesSelector(pattern, name) {
			names = append(names, name)
			if len(names) > ingest.MaxSelectedNames {
				return nil, ErrArchive
			}
		}
	}
	slices.Sort(names)
	return names, nil
}

func (r Reader) readLocated(inventory map[string]*zip.File, names []string, limit int64) ([]ingest.SubjectBytes, error) {
	objects := make([]ingest.SubjectBytes, 0, len(names))
	for _, name := range names {
		data, err := r.readMember(inventory[name])
		if err != nil || int64(len(data)) > limit {
			return objects, ErrArchive
		}
		objects = append(objects, ingest.SubjectBytes{Name: name, Bytes: data})
	}
	return objects, nil
}
