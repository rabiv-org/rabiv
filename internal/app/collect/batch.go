package collect

import (
	"context"
	"errors"
	"io"
	"time"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
)

type Target struct {
	Build      build.Context `json:"build"`
	WorkflowID string        `json:"workflow_id"`
	ManifestID string        `json:"manifest_id"`
}

type ProducedEvidence struct {
	Build     build.Identity            `json:"build"`
	Reference *artifact.ObjectReference `json:"reference,omitempty"`
	Code      string                    `json:"code,omitempty"`
}

type BatchRequest struct {
	Capture                            artifact.ObjectReference
	Targets                            []Target
	ID, RunnerSystemID, HostID, BootID string
	At                                 time.Time
	MaxCapture                         int64
}

// ProduceBatch decodes, correlates and stores one shared evidence object. Each
// job gets an independently committed v1 manifest, not a duplicate event array.
// Store failures remain errors and partial ACKs; no producer failure is invented.
func ProduceBatch(ctx context.Context, source acquire.Source, sink acquire.Sink, q BatchRequest) ([]ProducedEvidence, error) {
	c, r, shared, err := produceRuntime(ctx, source, sink, q, correlate.MaxEvidenceBytes)
	if err != nil {
		return nil, err
	}
	return writeBatch(ctx, sink, q.Targets, c, r, shared, q.At)
}

// ProduceCheckpoint stores one shared correlated prefix without duplicating
// per-job manifests. The internal checkpoint envelope binds its target metadata.
func ProduceCheckpoint(ctx context.Context, source acquire.Source, sink acquire.Sink, q BatchRequest) (artifact.ObjectReference, error) {
	if q.MaxCapture > MaxCheckpointCaptureBytes {
		return artifact.ObjectReference{}, correlate.ErrEnvelope
	}
	_, _, ref, err := produceRuntime(ctx, source, sink, q, MaxCheckpointEvidenceBytes)
	return ref, err
}

func produceRuntime(ctx context.Context, source acquire.Source, sink acquire.Sink, q BatchRequest, outputLimit int64) (correlate.Capture, correlate.Result, artifact.ObjectReference, error) {
	var c correlate.Capture
	var r correlate.Result
	var shared artifact.ObjectReference
	if q.MaxCapture <= 0 || q.MaxCapture > correlate.MaxCaptureBytes || artifact.ValidateID(q.RunnerSystemID) != nil || artifact.ValidateID(q.HostID) != nil || artifact.ValidateID(q.BootID) != nil {
		return c, r, shared, errors.New("invalid batch capture envelope")
	}
	complete, err := validateTargets(q.Targets, q.ID, q.At)
	if err != nil {
		return c, r, shared, err
	}
	if len(complete) > 0 {
		if q.Capture.Validate() != nil {
			return c, r, shared, errors.New("invalid batch capture reference")
		}
		data, err := source.Get(ctx, q.Capture, q.MaxCapture)
		if err != nil {
			return c, r, shared, err
		}
		recordLimit, diagnosticLimit := correlate.MaxCaptureRecords, correlate.MaxDiagnosticRecords
		if outputLimit == MaxCheckpointEvidenceBytes {
			recordLimit, diagnosticLimit = MaxCheckpointRecords, MaxCheckpointDiagnostics
		}
		c, r, err = correlate.DecodeAndResolveBoundedOnRunner(data, q.MaxCapture, complete, q.RunnerSystemID, recordLimit, diagnosticLimit)
		if err != nil {
			return c, r, shared, err
		}
		if !q.captureMatches(c) {
			return c, r, shared, errors.New("capture identity, host or boot binding mismatch")
		}
		uncertainty := correlate.DescribeUncertainty(c, complete, q.RunnerSystemID)
		if err := uncertainty.Validate(r); err != nil {
			return c, r, shared, err
		}
		shared, err = putObject(ctx, sink, q.ID, outputLimit, func(w io.Writer) error {
			return encodeRuntimeEvidence(ctx, w, q.Capture, r, &uncertainty)
		})
		if err != nil {
			return c, r, shared, err
		}
	}
	return c, r, shared, nil
}

func (q BatchRequest) captureMatches(c correlate.Capture) bool {
	return c.CaptureID == q.Capture.ID && c.HostID == q.HostID && c.BootID == q.BootID
}

func validateTargets(targets []Target, id string, at time.Time) ([]build.Context, error) {
	if len(targets) == 0 || len(targets) > 1024 || artifact.ValidateID(id) != nil || build.ValidateTime(at) != nil {
		return nil, errors.New("invalid evidence batch")
	}
	var budget correlate.TargetBudget
	seen := map[build.Identity]bool{}
	ids := map[string]bool{}
	complete := []build.Context{}
	for _, t := range targets {
		if t.Build.Validate() != nil || budget.Add(t.Build) != nil || seen[t.Build.Identity] || ids[t.ManifestID] || t.ManifestID == id || artifact.ValidateID(t.ManifestID) != nil || artifact.ValidateID(t.WorkflowID) != nil {
			return nil, errors.New("invalid evidence batch target")
		}
		seen[t.Build.Identity], ids[t.ManifestID] = true, true
		if t.Build.ValidateComplete() == nil {
			complete = append(complete, t.Build)
		}
	}
	return complete, nil
}

func writeBatch(ctx context.Context, sink acquire.Sink, targets []Target, c correlate.Capture, r correlate.Result, ref artifact.ObjectReference, at time.Time) ([]ProducedEvidence, error) {
	counts := map[string]uint64{}
	for _, e := range r.Events {
		if e.Resolution == "MATCHED" {
			counts[e.ScopeID]++
		}
	}
	scopes := map[build.Identity][]build.ExecutionScope{}
	for _, s := range r.Scopes {
		scopes[s.Build] = append(scopes[s.Build], s.Execution)
	}
	loss := captureLoss(c)
	results := make([]ProducedEvidence, 0, len(targets))
	var failure error
	for _, t := range targets {
		m := v1.EvidenceManifest{ManifestHeader: v1.ManifestHeader{SchemaVersion: v1.SchemaVersion, Kind: v1.KindEvidenceManifest, ManifestID: t.ManifestID, WorkflowID: t.WorkflowID, Build: t.Build, RecordedAt: at, State: v1.Finalized}}
		if t.Build.ValidateComplete() != nil {
			m.State, m.Failure = v1.Failed, &v1.Failure{Code: v1.InputUnavailable}
		} else {
			selected := append([]build.ExecutionScope{}, scopes[t.Build.Identity]...)
			m.Payload = bundleForScopes(c, r.Gaps, selected, ref, counts, loss)
			if c.Interrupted {
				m.State, m.Failure = v1.Failed, &v1.Failure{Code: v1.InputUnavailable}
			}
		}
		out := ProducedEvidence{Build: t.Build.Identity}
		committed, err := writeEvidenceManifest(ctx, sink, m)
		if err != nil {
			out.Code = "MANIFEST_COMMIT_FAILED"
			failure = errors.Join(failure, err)
		} else {
			out.Reference = &committed
		}
		results = append(results, out)
	}
	return results, failure
}
