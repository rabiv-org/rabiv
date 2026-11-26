package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
)

type FinalizeRequest struct {
	JobRef                          artifact.ObjectReference
	WorkerRef                       *artifact.ObjectReference
	ManifestID, WorkflowID, GroupID string
	Subjects                        []string
	At                              time.Time
	MaxArchive, MaxEntry, MaxSBOM   int64
	Selection                       *Selection
}

// Finalize copies independently hash-checked snapshots into Ingestor's namespace.
// It binds the exact fetched-job snapshot, archive and explicit subject selection.
// It does not trust a worker's AUTHENTICATED claim or authorize a release. Worker
// subject-to-archive extraction remains a producer claim until Phase 5 evaluation.
func Finalize(ctx context.Context, fetch, worker acquire.Source, out acquire.Sink, q FinalizeRequest) (artifact.ObjectReference, error) {
	if q.Selection != nil {
		refs, err := FinalizeSelection(ctx, fetch, worker, out, q)
		return refs.Manifest, err
	}
	return finalizeExact(ctx, fetch, worker, out, q)
}

// finalizeExact retains the Phase 3 exact-name handoff, without claiming a new
// selection index exists for historical Worker results.
func finalizeExact(ctx context.Context, fetch, worker acquire.Source, out acquire.Sink, q FinalizeRequest) (artifact.ObjectReference, error) {
	var zero artifact.ObjectReference
	selected, err := q.validate()
	if err != nil {
		return zero, err
	}
	data, err := fetch.Get(ctx, q.JobRef, 1<<20)
	if err != nil {
		return zero, err
	}
	job, err := acquire.DecodeJob(data)
	if err != nil {
		return zero, err
	}
	if !job.ArtifactsRequested {
		return zero, errors.New("artifact finalization requires artifact-bearing fetch input")
	}
	m := v1.ArtifactManifest{ManifestHeader: v1.ManifestHeader{SchemaVersion: v1.SchemaVersion, Kind: v1.KindArtifactManifest, ManifestID: q.ManifestID, WorkflowID: q.WorkflowID, Build: job.Build, RecordedAt: q.At, State: v1.Failed, Failure: job.Failure}}

	if job.Failure != nil {
		return writeArtifactManifest(ctx, out, q.ManifestID, m)
	}
	if q.WorkerRef == nil {
		m.Failure = &v1.Failure{Code: v1.InputUnavailable}
		return writeArtifactManifest(ctx, out, q.ManifestID, m)
	}
	data, err = worker.Get(ctx, *q.WorkerRef, 1<<20)
	if err != nil {
		return zero, err
	}
	r, err := DecodeWorker(data)
	if err != nil {
		return zero, err
	}
	if err := bindWorkerResult(q, job, r, selected); err != nil {
		return zero, err
	}
	if r.Failure != nil {
		m.Failure = r.Failure
		return writeArtifactManifest(ctx, out, q.ManifestID, m)
	}
	transport, err := copySnapshot(ctx, out, fetch, r.Archive, q.MaxArchive)
	if err != nil {
		return zero, err
	}
	p := &v1.ArtifactPayload{Transport: artifact.TransportArchive{Reference: transport, MediaType: "application/zip"}, SubjectGroup: artifact.SubjectGroup{ID: q.GroupID, Subjects: []artifact.Subject{}}}
	for _, s := range r.Subjects {
		ref, e := copySnapshot(ctx, out, worker, s.Reference, q.MaxEntry)
		if e != nil {
			return zero, e
		}
		if ref.Digest != s.Subject.Digest {
			return zero, errors.New("subject byte integrity mismatch")
		}
		p.SubjectGroup.Subjects = append(p.SubjectGroup.Subjects, s.Subject)
	}
	if err := finalizeMetadata(ctx, worker, out, q, r, p); err != nil {
		return zero, err
	}
	m.Payload = p
	m.State = v1.Finalized
	m.Failure = nil
	return writeArtifactManifest(ctx, out, q.ManifestID, m)
}

func bindWorkerResult(q FinalizeRequest, job acquire.Job, r WorkerResult, selected map[string]bool) error {
	if !r.JobRef.Equal(q.JobRef) || !r.Build.Consistent(job.Build) || r.Build.ValidateComplete() != nil || job.Archive == nil || !r.Archive.Equal(*job.Archive) {
		return errors.New("worker job/archive binding mismatch")
	}
	if q.Selection != nil {
		if r.Selection == nil || !r.Selection.Request.Equal(*q.Selection) || r.Selection.Digest != q.Selection.Digest() {
			return errors.New("worker selection/locator binding mismatch")
		}
		return nil
	}
	if r.Selection != nil {
		return errors.New("selected worker requires the complete expected selection")
	}
	if len(selected) != len(r.RequestedSubjects) {
		return errors.New("worker subject selection mismatch")
	}
	for _, name := range r.RequestedSubjects {
		if !selected[name] {
			return errors.New("worker subject selection mismatch")
		}
	}

	return nil
}

func copySnapshot(ctx context.Context, out acquire.Sink, source acquire.Source, ref artifact.ObjectReference, limit int64) (artifact.ObjectReference, error) {
	b, err := source.Get(ctx, ref, limit)
	if err != nil {
		return artifact.ObjectReference{}, err
	}
	return storeContent(ctx, out, b, limit)
}

func finalizeMetadata(ctx context.Context, worker acquire.Source, out acquire.Sink, q FinalizeRequest, r WorkerResult, p *v1.ArtifactPayload) error {
	index := SBOMBundle{Version: "sbom-bundle/v1", SBOMs: []SBOMObject{}, Issues: r.Issues}
	for _, s := range r.SBOMs {
		ref, e := copySnapshot(ctx, out, worker, s.Reference, q.MaxSBOM)
		if e != nil {
			return e
		}
		s.Reference = ref
		index.SBOMs = append(index.SBOMs, s)
	}
	if r.ExistingSBOM != nil {
		ref, e := copySnapshot(ctx, out, worker, *r.ExistingSBOM, q.MaxSBOM)
		if e != nil {
			return e
		}
		index.ExistingSBOM = &ref
	}
	if r.ProvenanceRaw != nil {
		ref, e := copySnapshot(ctx, out, worker, *r.ProvenanceRaw, 1<<20)
		if e != nil {
			return e
		}
		index.ProvenanceRaw = &ref
		if r.Provenance != nil {
			claim := *r.Provenance
			claim.Reference = ref
			p.Provenance = &claim
		}
	}
	if r.Selection != nil {
		index.Version = "sbom-bundle/v2"
		var err error
		index.ProvenanceCandidates, err = copyLocated(ctx, worker, out, r.ProvenanceCandidates, 1<<20)
		if err != nil {
			return err
		}
		index.SBOMCandidates, err = copyLocated(ctx, worker, out, r.SBOMCandidates, q.MaxSBOM)
		if err != nil {
			return err
		}
	}
	encoded, err := json.Marshal(index)
	if err != nil {
		return err
	}
	ref, err := out.Put(ctx, "sha256-"+acquire.Hash(encoded).Value, bytes.NewReader(encoded), 1<<20)
	if err != nil {
		return err
	}
	p.SBOMRef = &ref

	return nil
}

func writeArtifactManifest(ctx context.Context, out acquire.Sink, id string, m v1.ArtifactManifest) (artifact.ObjectReference, error) {
	if e := m.Validate(); e != nil {
		return artifact.ObjectReference{}, e
	}
	b, e := json.Marshal(m)
	if e != nil {
		return artifact.ObjectReference{}, e
	}
	if _, e = v1.DecodeArtifactManifest(b); e != nil {
		return artifact.ObjectReference{}, e
	}
	return out.Put(ctx, id, bytes.NewReader(b), 1<<20)
}

func (q FinalizeRequest) validate() (map[string]bool, error) {
	if artifact.ValidateID(q.ManifestID) != nil || artifact.ValidateID(q.WorkflowID) != nil || artifact.ValidateID(q.GroupID) != nil || build.ValidateTime(q.At) != nil || q.JobRef.Validate() != nil || !validByteLimits(q.MaxArchive, q.MaxEntry, q.MaxSBOM) {
		return nil, errors.New("invalid finalization request")
	}

	return subjectSelection(q.Subjects, q.JobRef.Digest)
}
