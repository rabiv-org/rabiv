package verify

import (
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

func evaluateStatic(rule policy.Rule, f staticFacts, q Request, budget *findingBudget) RuleResult {
	r := newRuleResult(rule, f.applicable, f.references)
	if !f.applicable {
		r.Reasons = append(r.Reasons, "STATIC_OUT_OF_SCOPE")
		return r
	}
	if f.base != "" || f.index == nil {
		r.note(combine(Inconclusive, f.base), "STATIC_INPUT_UNAVAILABLE")
		return r
	}
	if f.provRef != nil {
		r.References = append(r.References, *f.provRef)
	}
	// Required selectors are independent of provenance. This is a known missing
	// artifact requirement, never mislabeled as a digest mismatch or bad SBOM.
	for _, missing := range f.index.Selection.Missing {
		r.note(Violation, "REQUIRED_ARTIFACT_SELECTOR_MISSING")
		r.Evaluated++
		budget.add(&r, Finding{Reference: *q.IndexRef, Subject: missing})
	}
	switch rule.Type {
	case policy.ArtifactDigest:
		evaluateDigests(&r, f, budget)
	case policy.ProvenanceRequired, policy.ProvenanceComplete:
		evaluateProvenance(&r, f, budget)
	case policy.SBOMBinding:
		evaluateSBOMs(&r, f, budget)
	default:
		r.note(AssessmentError, "UNSUPPORTED_TYPED_RULE")
	}
	return r
}

func evaluateDigests(r *RuleResult, f staticFacts, budget *findingBudget) {
	if f.provState != "AVAILABLE" || f.provenance.Claim == nil {
		status := Inconclusive
		switch f.provState {
		case "ERROR":
			status = AssessmentError
		case "UNAVAILABLE":
			status = producerStatus(f.index.Failure)
		}
		r.note(status, "SUPPORTED_SUBJECT_CLAIMS_UNAVAILABLE")
		return
	}
	claims := map[string]artifact.Digest{}
	for _, s := range f.provenance.Claim.Subjects {
		claims[s.Name] = s.Digest
	}
	for _, s := range f.subjects {
		if !s.valid {
			r.note(AssessmentError, "SUBJECT_INTEGRITY_OR_READ_FAILED")
			continue
		}
		claim, exists := claims[s.object.Subject.Name]
		if !exists {
			r.note(Inconclusive, "SUBJECT_CLAIM_MISSING")
			continue
		}
		r.Evaluated++
		actual := s.object.Subject.Digest
		if actual != claim {
			r.note(Violation, "SUBJECT_DIGEST_MISMATCH")
			budget.add(r, Finding{Reference: s.object.Reference, Subject: s.object.Subject.Name, Actual: &actual, Claimed: &claim})
		} else {
			r.note(NoViolationObserved, "SUBJECT_DIGEST_MATCHES_CLAIM")
		}
	}
	if len(f.subjects) != len(f.index.Selection.Resolved) || len(f.subjects) == 0 {
		r.note(producerStatus(f.index.Failure), "SUBJECT_PROCESSING_INCOMPLETE")
	}
}

func evaluateProvenance(r *RuleResult, f staticFacts, budget *findingBudget) {
	switch f.provState {
	case "MISSING":
		r.note(Violation, "REQUIRED_PROVENANCE_MISSING")
		r.Evaluated++
	case "AMBIGUOUS":
		r.note(Inconclusive, "PROVENANCE_LOCATOR_AMBIGUOUS")
	case "ERROR":
		r.note(AssessmentError, "PROVENANCE_VERIFICATION_FAILED")
	case "AVAILABLE":
		r.Evaluated++
		switch {
		case f.provenance.Claim == nil:
			r.note(Violation, "PROVENANCE_INVALID_OR_UNSUPPORTED")
		case r.Type == policy.ProvenanceComplete:
			evaluateCompleteness(r, f, budget)
		default:
			r.note(NoViolationObserved, "SUPPORTED_PROVENANCE_PRESENT")
		}
		for _, issue := range f.provenance.Issues {
			if r.Type == policy.ProvenanceComplete || f.provenance.Claim == nil {
				r.note(r.Status, issue)
			}
		}
	default:
		r.note(producerStatus(f.index.Failure), "PROVENANCE_NOT_ACQUIRED")
	}
}

func evaluateCompleteness(r *RuleResult, f staticFacts, budget *findingBudget) {
	if !f.provenance.Complete {
		r.note(Violation, "SUPPORTED_PROFILE_INCOMPLETE")
	} else {
		r.note(NoViolationObserved, "SUPPORTED_PROFILE_COMPLETE")
	}
	claims := map[string]bool{}
	for _, s := range f.provenance.Claim.Subjects {
		claims[s.Name] = true
	}
	for _, name := range f.index.Selection.Resolved {
		if !claims[name] {
			r.note(Violation, "PROFILE_SELECTED_SUBJECT_MISSING")
			budget.add(r, Finding{Reference: *f.provRef, Subject: name})
		}
	}
}

func evaluateSBOMs(r *RuleResult, f staticFacts, budget *findingBudget) {
	if f.metadata == nil {
		status := producerStatus(f.index.Failure)
		if f.provState == "ERROR" {
			status = AssessmentError
		}
		r.note(status, "SBOM_METADATA_UNAVAILABLE")
		return
	}
	for _, s := range f.subjects {
		if !s.valid {
			r.note(AssessmentError, "SUBJECT_INTEGRITY_OR_READ_FAILED")
			continue
		}
		fact, present := f.sboms[s.object.Subject.Name]
		if !present {
			if f.index.Failure != nil {
				r.note(producerStatus(f.index.Failure), "SBOM_NOT_PRODUCED")
			} else {
				r.note(Violation, "REQUIRED_SBOM_MISSING")
			}
			continue
		}
		r.Evaluated++
		r.note(fact.status, fact.code)
		if fact.status == Violation {
			budget.add(r, Finding{Reference: *fact.ref, Subject: s.object.Subject.Name})
		}
	}
	if len(f.subjects) != len(f.index.Selection.Resolved) || len(f.subjects) == 0 {
		r.note(producerStatus(f.index.Failure), "SUBJECT_PROCESSING_INCOMPLETE")
	}
}
