package verify

import (
	"context"
	"slices"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/provenance"
)

type staticSubject struct {
	object ingest.SubjectObject
	valid  bool
}

type sbomFact struct {
	ref    *artifact.ObjectReference
	status Status
	code   string
}

type staticFacts struct {
	applicable bool
	manifest   *v1.ArtifactManifest
	index      *ingest.ArtifactIndex
	metadata   *ingest.SBOMBundle
	subjects   []staticSubject
	provenance provenance.Inspection
	provState  string
	provRef    *artifact.ObjectReference
	sboms      map[string]sbomFact
	problems   []Problem
	references []artifact.ObjectReference
	base       Status
}

func (f *staticFacts) problem(status Status, code string, ref *artifact.ObjectReference) {
	f.problems = append(f.problems, Problem{Domain: "static", Status: status, Code: code, Reference: ref})
}

func verifyStatic(ctx context.Context, source acquire.Source, checks Checks, q Request) staticFacts {
	f := staticFacts{applicable: q.StaticApplicable, sboms: map[string]sbomFact{}, provState: "UNAVAILABLE"}
	if !q.StaticApplicable {
		return f
	}
	if q.ArtifactRef == nil || q.IndexRef == nil || q.JobRef == nil {
		f.base = Inconclusive
		f.problem(Inconclusive, "STATIC_INPUT_OR_SELECTION_INDEX_UNAVAILABLE", q.ArtifactRef)
		return f
	}
	f.references = []artifact.ObjectReference{*q.ArtifactRef, *q.IndexRef}
	if !f.loadIndex(ctx, source, q) {
		return f
	}
	i := f.index
	if i.Failure != nil {
		f.problem(producerStatus(i.Failure), "STATIC_PRODUCER_FAILED", q.IndexRef)
	}
	if i.Transport != nil {
		if _, err := readObject(ctx, source, *i.Transport, q.Limits.Archive); err != nil {
			f.problem(AssessmentError, "TRANSPORT_READ_FAILED", i.Transport)
		}
	}
	for _, s := range i.Subjects {
		_, err := readObject(ctx, source, s.Reference, q.Limits.Subject)
		f.subjects = append(f.subjects, staticSubject{object: s, valid: err == nil})
		if err != nil {
			ref := s.Reference
			f.problem(AssessmentError, "SUBJECT_READ_FAILED", &ref)
		}
	}
	if !i.Selection.InventoryComplete {
		f.problem(producerStatus(i.Failure), "ARCHIVE_INSPECTION_UNAVAILABLE", q.IndexRef)
	}
	if len(i.Selection.Missing) > 0 {
		f.problem(Inconclusive, "REQUIRED_SELECTOR_MISSING", q.IndexRef)
	}
	f.inspectMetadata(ctx, source, checks, q)
	return f
}

func (f *staticFacts) loadIndex(ctx context.Context, source acquire.Source, q Request) bool {
	data, err := readObject(ctx, source, *q.ArtifactRef, 1<<20)
	if err != nil {
		f.base = AssessmentError
		f.problem(AssessmentError, "ARTIFACT_MANIFEST_READ_FAILED", q.ArtifactRef)
		return false
	}
	m, err := v1.DecodeArtifactManifest(data)
	if err != nil || !headerMatches(m.ManifestHeader, *q.ArtifactRef, q) {
		f.base = AssessmentError
		f.problem(AssessmentError, "ARTIFACT_MANIFEST_INVALID_BINDING", q.ArtifactRef)
		return false
	}
	data, err = readObject(ctx, source, *q.IndexRef, 1<<20)
	if err != nil {
		f.base = AssessmentError
		f.problem(AssessmentError, "ARTIFACT_INDEX_READ_FAILED", q.IndexRef)
		return false
	}
	i, err := ingest.DecodeArtifactIndex(data)
	if err != nil || !bindStaticIndex(i, m, q) {
		f.base = AssessmentError
		f.problem(AssessmentError, "ARTIFACT_INDEX_INVALID_BINDING", q.IndexRef)
		return false
	}
	f.index, f.manifest = &i, &m
	if m.State == v1.Pending {
		f.base = Inconclusive
		f.problem(Inconclusive, "ARTIFACT_PRODUCER_PENDING", q.ArtifactRef)
		return false
	}
	return true
}

func bindStaticIndex(i ingest.ArtifactIndex, m v1.ArtifactManifest, q Request) bool {
	if !i.Manifest.Equal(*q.ArtifactRef) || !i.JobRef.Equal(*q.JobRef) || i.GroupID != q.GroupID || !i.Selection.Request.Equal(*q.Selection) || i.Selection.Digest != q.Selection.Digest() {
		return false
	}
	if (i.Failure == nil) != (m.Failure == nil) || i.Failure != nil && *i.Failure != *m.Failure {
		return false
	}
	if m.State != v1.Finalized {
		return m.Payload == nil // Partial output is represented only by the index.
	}
	return bindFinalizedIndex(i, m)
}

func bindFinalizedIndex(i ingest.ArtifactIndex, m v1.ArtifactManifest) bool {
	p := m.Payload
	if p == nil || i.Transport == nil || !i.Transport.Equal(p.Transport.Reference) || p.SubjectGroup.ID != i.GroupID || len(p.SubjectGroup.Subjects) != len(i.Subjects) || p.SBOMRef == nil || i.Metadata == nil || !p.SBOMRef.Equal(*i.Metadata) {
		return false
	}
	for _, s := range i.Subjects {
		if !slices.Contains(p.SubjectGroup.Subjects, s.Subject) {
			return false
		}
	}
	return true
}

func (f *staticFacts) inspectMetadata(ctx context.Context, source acquire.Source, checks Checks, q Request) {
	i := f.index
	if i.Metadata == nil {
		f.problem(producerStatus(i.Failure), "STATIC_METADATA_UNAVAILABLE", q.IndexRef)
		return
	}
	data, err := readObject(ctx, source, *i.Metadata, 1<<20)
	if err != nil {
		f.provState = "ERROR"
		f.problem(AssessmentError, "STATIC_METADATA_READ_FAILED", i.Metadata)
		return
	}
	b, err := ingest.DecodeSBOMBundle(data)
	if err != nil || ingest.ValidateMetadataBinding(b, *i) != nil || !advertisedRawBinding(f.manifest, b) {
		f.provState = "ERROR"
		f.problem(AssessmentError, "STATIC_METADATA_INVALID_BINDING", i.Metadata)
		return
	}
	f.metadata = &b
	f.references = append(f.references, *i.Metadata)
	f.verifyProvenance(ctx, source, checks, q)
	f.verifySBOMs(ctx, source, checks, q)
	for _, ref := range providedMetadataRefs(b) {
		if _, err := readObject(ctx, source, ref, q.Limits.SBOM); err != nil {
			r := ref
			f.problem(AssessmentError, "SUPPLIED_METADATA_READ_FAILED", &r)
		}
	}
}

func advertisedRawBinding(m *v1.ArtifactManifest, b ingest.SBOMBundle) bool {
	if m.Payload == nil || m.Payload.Provenance == nil {
		return true
	}
	return b.ProvenanceRaw != nil && m.Payload.Provenance.Reference.Equal(*b.ProvenanceRaw)
}

func providedMetadataRefs(b ingest.SBOMBundle) []artifact.ObjectReference {
	refs := []artifact.ObjectReference{}
	if b.ExistingSBOM != nil {
		refs = append(refs, *b.ExistingSBOM)
	}
	for _, o := range b.SBOMCandidates {
		refs = append(refs, o.Reference)
	}
	return refs
}
