package verify

import (
	"context"
	"errors"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/provenance"
)

func (f *staticFacts) verifyProvenance(ctx context.Context, source acquire.Source, checks Checks, q Request) {
	b, selection := f.metadata, f.index.Selection
	if len(selection.ProvenanceMatches) > 1 {
		f.provState = "AMBIGUOUS"
		for _, c := range b.ProvenanceCandidates {
			if _, err := readObject(ctx, source, c.Reference, 1<<20); err != nil {
				f.provState = "ERROR"
				ref := c.Reference
				f.problem(AssessmentError, "PROVENANCE_CANDIDATE_READ_FAILED", &ref)
			}
		}
		return
	}
	if b.ProvenanceRaw == nil {
		if selection.InventoryComplete && len(selection.ProvenanceMatches) == 0 && selection.Request.Provenance != "" {
			f.provState = "MISSING"
		}
		return
	}
	f.provRef = b.ProvenanceRaw
	data, err := readObject(ctx, source, *b.ProvenanceRaw, 1<<20)
	if err != nil || checks.Provenance == nil {
		f.provState = "ERROR"
		f.problem(AssessmentError, "PROVENANCE_READ_OR_PARSER_FAILED", b.ProvenanceRaw)
		return
	}
	inspection := checks.Provenance(data, *b.ProvenanceRaw)
	if !validInspection(inspection, *b.ProvenanceRaw) {
		f.provState = "ERROR"
		f.problem(AssessmentError, "PROVENANCE_PROJECTION_INVALID_BINDING", b.ProvenanceRaw)
		return
	}
	f.provenance = inspection
	f.provState = "AVAILABLE"
	if !f.projectionMatches() {
		f.provState = "ERROR"
		f.problem(AssessmentError, "PROVENANCE_PROJECTION_INVALID_BINDING", b.ProvenanceRaw)
	}
}

func validInspection(p provenance.Inspection, ref artifact.ObjectReference) bool {
	if p.Validate() != nil {
		return false
	}
	if p.Claim != nil {
		return p.Claim.Reference.Equal(ref)
	}
	return len(p.Issues) > 0
}

func (f *staticFacts) projectionMatches() bool {
	if f.manifest.Payload == nil {
		return true // FAILED profile has raw/indexed refs, no advertised v1 projection.
	}
	a, b := f.manifest.Payload.Provenance, f.provenance.Claim
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Reference.Equal(b.Reference) && a.Generator == b.Generator && a.StatementType == b.StatementType && a.PredicateType == b.PredicateType && a.OriginStatus == b.OriginStatus && a.AuthenticationRef == nil && a.ClaimedBuild == nil && b.ClaimedBuild == nil && len(a.Subjects) == len(b.Subjects) && artifact.ContainsSubjects(a.Subjects, b.Subjects)
}

func (f *staticFacts) verifySBOMs(ctx context.Context, source acquire.Source, checks Checks, q Request) {
	for _, s := range f.metadata.SBOMs {
		ref := s.Reference
		fact := sbomFact{ref: &ref, status: NoViolationObserved, code: "SBOM_BINDING_VALIDATED"}
		data, err := readObject(ctx, source, ref, q.Limits.SBOM)
		if err != nil || checks.SBOM == nil {
			fact.status, fact.code = AssessmentError, "SBOM_READ_OR_VALIDATOR_FAILED"
			f.problem(AssessmentError, fact.code, &ref)
		} else if err := checks.SBOM(data, s.Subject.Digest); err != nil {
			var input *acquire.InputError
			if errors.As(err, &input) && (input.Code == v1.InvalidInput || input.Code == v1.UnsupportedInput) {
				fact.status, fact.code = Violation, "SBOM_INVALID_OR_WRONG_BINDING"
			} else {
				fact.status, fact.code = AssessmentError, "SBOM_VALIDATOR_FAILED"
			}
			f.problem(nonViolation(fact.status), fact.code, &ref)
		}
		f.sboms[s.Subject.Name] = fact
	}
}

// Mandatory input checks retain inadequacy without inventing a policy violation
// when the policy has no corresponding required-input rule.
func nonViolation(status Status) Status {
	if status == Violation {
		return Inconclusive
	}
	return status
}
