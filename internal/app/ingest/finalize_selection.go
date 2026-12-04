package ingest

import (
	"context"
	"errors"
	"slices"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

// FinalizeSelection preserves the legacy manifest and adds an explicitly
// acknowledged protected index for the functional verifier. Object copies and
// their binding are independently checked; ZIP reconstruction is not performed.
func FinalizeSelection(ctx context.Context, fetch, worker acquire.Source, out acquire.Sink, q FinalizeRequest) (Finalization, error) {
	var zero Finalization
	if _, err := q.validate(); err != nil {
		return zero, err
	}
	if q.Selection == nil || q.Selection.Validate() != nil || !slices.Equal(q.Subjects, q.Selection.Subjects) || artifact.ValidateID(q.ManifestID+".index") != nil {
		return zero, ErrSelection
	}
	data, err := fetch.Get(ctx, q.JobRef, 1<<20)
	if err != nil {
		return zero, err
	}
	job, err := acquire.DecodeJob(data)
	if err != nil || !job.ArtifactsRequested {
		return zero, errors.New("invalid artifact-bearing fetched job")
	}
	m := v1.ArtifactManifest{ManifestHeader: v1.ManifestHeader{SchemaVersion: v1.SchemaVersion, Kind: v1.KindArtifactManifest, ManifestID: q.ManifestID, WorkflowID: q.WorkflowID, Build: job.Build, RecordedAt: q.At, State: v1.Failed, Failure: job.Failure}}
	index := ArtifactIndex{Version: "artifact-index/v1", JobRef: q.JobRef, GroupID: q.GroupID, Selection: NewSelectionResult(*q.Selection), Subjects: []SubjectObject{}, Failure: job.Failure}
	if job.Failure != nil {
		if q.WorkerRef != nil {
			return zero, errors.New("worker reference conflicts with unavailable fetch")
		}
		return finishSelection(ctx, out, q, m, index)
	}
	if q.WorkerRef == nil {
		m.Failure = &v1.Failure{Code: v1.InputUnavailable}
		index.Failure = m.Failure
		return finishSelection(ctx, out, q, m, index)
	}
	return finalizeInspected(ctx, fetch, worker, out, q, job, m, index)
}

func finalizeInspected(ctx context.Context, fetch, worker acquire.Source, out acquire.Sink, q FinalizeRequest, job acquire.Job, m v1.ArtifactManifest, index ArtifactIndex) (Finalization, error) {
	var zero Finalization
	data, err := worker.Get(ctx, *q.WorkerRef, 1<<20)
	if err != nil {
		return zero, err
	}
	r, err := DecodeWorker(data)
	if err != nil {
		return zero, err
	}
	if err := bindWorkerResult(q, job, r, nil); err != nil {
		return zero, err
	}
	transport, err := copySnapshot(ctx, out, fetch, r.Archive, q.MaxArchive)
	if err != nil {
		return zero, err
	}
	index.Transport, index.WorkerRef, index.Failure, index.Selection = &transport, q.WorkerRef, r.Failure, *r.Selection
	p := &v1.ArtifactPayload{Transport: artifact.TransportArchive{Reference: transport, MediaType: "application/zip"}, SubjectGroup: artifact.SubjectGroup{ID: q.GroupID, Subjects: []artifact.Subject{}}}
	for _, s := range r.Subjects {
		ref, err := copySnapshot(ctx, out, worker, s.Reference, q.MaxEntry)
		if err != nil {
			return zero, err
		}
		if ref.Digest != s.Subject.Digest {
			return zero, errors.New("subject byte integrity mismatch")
		}
		s.Reference = ref
		index.Subjects = append(index.Subjects, s)
		p.SubjectGroup.Subjects = append(p.SubjectGroup.Subjects, s.Subject)
	}
	if err := finalizeMetadata(ctx, worker, out, q, r, p); err != nil {
		return zero, err
	}
	index.Metadata, m.Failure = p.SBOMRef, r.Failure
	if r.Failure == nil {
		m.State, m.Payload = v1.Finalized, p
	}
	return finishSelection(ctx, out, q, m, index)
}
