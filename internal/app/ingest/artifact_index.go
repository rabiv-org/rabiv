package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

// ArtifactIndex is a protected Finalizer -> Verifier companion, not a v1 field
// or release grant. It binds the exact manifest bytes and original selection,
// and retains readable partial objects even when the v1 manifest is FAILED.
// Callers must carry its explicit acknowledged ref; there is no implicit lookup.
type ArtifactIndex struct {
	Version   string                    `json:"version"`
	Manifest  artifact.ObjectReference  `json:"manifest"`
	JobRef    artifact.ObjectReference  `json:"job_ref"`
	WorkerRef *artifact.ObjectReference `json:"worker_ref,omitempty"`
	GroupID   string                    `json:"group_id"`
	Selection SelectionResult           `json:"selection"`
	Transport *artifact.ObjectReference `json:"transport,omitempty"`
	Subjects  []SubjectObject           `json:"subjects"`
	Metadata  *artifact.ObjectReference `json:"metadata,omitempty"`
	Failure   *v1.Failure               `json:"failure,omitempty"`
}

type Finalization struct {
	Manifest artifact.ObjectReference `json:"manifest"`
	Index    artifact.ObjectReference `json:"index"`
}

func (i ArtifactIndex) Validate() error {
	if err := i.validateEnvelope(); err != nil {
		return err
	}
	if err := i.validateOutcome(); err != nil {
		return err
	}
	selected := make(map[string]bool, len(i.Selection.Resolved))
	for _, name := range i.Selection.Resolved {
		selected[name] = true
	}
	r := WorkerResult{Subjects: i.Subjects}
	_, err := r.validateSubjects(selected)
	return err
}

func (i ArtifactIndex) validateEnvelope() error {
	if i.Version != "artifact-index/v1" || i.Manifest.Validate() != nil || i.JobRef.Validate() != nil || artifact.ValidateID(i.GroupID) != nil || i.Selection.Validate() != nil || i.Subjects == nil || len(i.Subjects) > MaxSelectedNames {
		return ErrSelection
	}
	for _, ref := range []*artifact.ObjectReference{i.WorkerRef, i.Transport, i.Metadata} {
		if ref != nil && ref.Validate() != nil {
			return ErrSelection
		}
	}
	return nil
}

func (i ArtifactIndex) validateOutcome() error {
	if i.WorkerRef == nil && (i.Selection.InventoryComplete || i.Transport != nil || len(i.Subjects) != 0 || i.Metadata != nil) {
		return ErrSelection
	}
	if i.Failure != nil {
		return i.Failure.Validate()
	}
	if !i.Selection.InventoryComplete || len(i.Selection.Missing) > 0 || len(i.Subjects) != len(i.Selection.Resolved) || len(i.Subjects) == 0 || i.Metadata == nil || i.Transport == nil || i.WorkerRef == nil {
		return ErrSelection
	}
	return nil
}

func DecodeArtifactIndex(data []byte) (ArtifactIndex, error) {
	var i ArtifactIndex
	if len(data) > 1<<20 || jsoninput.Decode(data, &i, true) != nil {
		return i, errors.New("invalid artifact index JSON")
	}
	return i, i.Validate()
}

func DecodeSBOMBundle(data []byte) (SBOMBundle, error) {
	var b SBOMBundle
	if len(data) > 1<<20 || jsoninput.Decode(data, &b, true) != nil || (b.Version != "sbom-bundle/v1" && b.Version != "sbom-bundle/v2") || b.SBOMs == nil || b.Issues == nil || len(b.SBOMs) > MaxSelectedNames || len(b.Issues) > 128 || len(b.ProvenanceCandidates) > MaxSelectedNames || len(b.SBOMCandidates) > MaxSelectedNames {
		return b, errors.New("invalid SBOM bundle")
	}
	return b, nil // Subject/ref/selection bindings are checked against ArtifactIndex.
}

// ValidateMetadataBinding is shared with the consumer; it checks only structure
// and advertised bindings. The consumer must still read/hash/parse every object.
func ValidateMetadataBinding(b SBOMBundle, i ArtifactIndex) error {
	if b.Version != "sbom-bundle/v2" {
		return ErrSelection
	}
	r := WorkerResult{Issues: b.Issues, ProvenanceRaw: b.ProvenanceRaw, ExistingSBOM: b.ExistingSBOM, SBOMs: b.SBOMs}
	if err := r.validateMetadata(); err != nil {
		return err
	}
	subjects := map[string]artifact.Digest{}
	for _, s := range i.Subjects {
		subjects[s.Subject.Name] = s.Subject.Digest
	}
	if err := r.validateSBOMs(subjects); err != nil {
		return err
	}
	if err := validateLocated(b.ProvenanceCandidates, i.Selection.ProvenanceMatches, b.ProvenanceRaw, i.Failure != nil); err != nil {
		return err
	}
	return validateLocated(b.SBOMCandidates, i.Selection.SBOMMatches, b.ExistingSBOM, i.Failure != nil)
}

func finishSelection(ctx context.Context, out acquire.Sink, q FinalizeRequest, m v1.ArtifactManifest, index ArtifactIndex) (Finalization, error) {
	var zero Finalization
	if err := m.Validate(); err != nil {
		return zero, err
	}
	data, err := json.Marshal(m)
	if err != nil {
		return zero, err
	}
	index.Manifest = artifact.ObjectReference{ID: m.ManifestID, Digest: acquire.Hash(data)}
	if err := index.Validate(); err != nil {
		return zero, err
	}
	encoded, err := json.Marshal(index)
	if err != nil {
		return zero, err
	}
	ref, err := out.Put(ctx, q.ManifestID+".index", bytes.NewReader(encoded), 1<<20)
	if err != nil {
		return zero, err
	}
	manifest, err := out.Put(ctx, m.ManifestID, bytes.NewReader(data), 1<<20)
	if err != nil {
		return zero, err // An orphan index never acknowledges a manifest publication.
	}
	if !manifest.Equal(index.Manifest) {
		return zero, errors.New("manifest acknowledgement mismatch")
	}
	return Finalization{Manifest: manifest, Index: ref}, nil
}

func copyLocated(ctx context.Context, source acquire.Source, out acquire.Sink, objects []LocatedObject, limit int64) ([]LocatedObject, error) {
	if len(objects) == 0 {
		return nil, nil
	}
	result := make([]LocatedObject, 0, len(objects))
	for _, o := range objects {
		ref, err := copySnapshot(ctx, out, source, o.Reference, limit)
		if err != nil {
			return nil, err
		}
		result = append(result, LocatedObject{Name: o.Name, Reference: ref})
	}
	return result, nil
}
