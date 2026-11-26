package ingest

import (
	"context"
	"slices"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

func newWorkerResult(ref artifact.ObjectReference, job acquire.Job, names []string, selection *SelectionResult) WorkerResult {
	version := workerResultVersion
	if selection != nil {
		version = selectedWorkerVersion
	}
	return WorkerResult{Version: version, Build: job.Build, JobRef: ref, Archive: *job.Archive, RequestedSubjects: slices.Clone(names), Subjects: []SubjectObject{}, SBOMs: []SBOMObject{}, Issues: []string{}, Selection: selection}
}

func (r WorkerResult) expectedSubjects() (map[string]bool, error) {
	if r.Selection == nil {
		if r.Version != workerResultVersion || len(r.ProvenanceCandidates)+len(r.SBOMCandidates) != 0 {
			return nil, ErrSelection
		}
		return subjectSelection(r.RequestedSubjects, r.JobRef.Digest)
	}
	s := r.Selection
	if r.Version != selectedWorkerVersion || s.Validate() != nil || !slices.Equal(s.Request.Subjects, r.RequestedSubjects) {
		return nil, ErrSelection
	}
	if !s.InventoryComplete && r.Failure == nil || len(s.Missing) > 0 && r.Failure == nil {
		return nil, ErrSelection
	}
	if err := validateLocated(r.ProvenanceCandidates, s.ProvenanceMatches, r.ProvenanceRaw, r.Failure != nil); err != nil {
		return nil, err
	}
	if err := validateLocated(r.SBOMCandidates, s.SBOMMatches, r.ExistingSBOM, r.Failure != nil); err != nil {
		return nil, err
	}
	if len(s.Resolved) == 0 && r.Failure != nil {
		return map[string]bool{}, nil
	}
	return subjectSelection(s.Resolved, r.JobRef.Digest)
}

func validateLocated(objects []LocatedObject, names []string, single *artifact.ObjectReference, failed bool) error {
	if len(objects) > len(names) || len(names) != 1 && single != nil || len(names) < 2 && len(objects) != 0 {
		return ErrSelection
	}
	seen := map[string]bool{}
	for _, o := range objects {
		if o.Reference.Validate() != nil || !slices.Contains(names, o.Name) || seen[o.Name] {
			return ErrSelection
		}
		seen[o.Name] = true
	}
	if !failed && (len(names) == 1 && single == nil || len(names) > 1 && len(objects) != len(names)) {
		return ErrSelection
	}
	return nil
}

func storeCandidates(ctx context.Context, out acquire.Sink, candidates []SubjectBytes, limit int64) ([]LocatedObject, error) {
	if len(candidates) < 2 {
		return nil, nil // The unique object uses the existing raw-reference fields.
	}
	objects := make([]LocatedObject, 0, len(candidates))
	for _, c := range candidates {
		ref, err := storeContent(ctx, out, c.Bytes, limit)
		if err != nil {
			return nil, err
		}
		objects = append(objects, LocatedObject{Name: c.Name, Reference: ref})
	}
	return objects, nil
}
