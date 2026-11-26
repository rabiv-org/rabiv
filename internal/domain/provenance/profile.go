package provenance

import "errors"

const SupportedProfile = "rabiv-slsa-1.2/v1"

// Inspection separates a supported received claim from the DACN profile's
// completeness. Neither field authenticates the generator or build integrity.
// Issues are bounded codes, never raw external parameters or credential values.
type Inspection struct {
	Profile  string
	Claim    *Reference
	Complete bool
	Issues   []string
}

// IsProjectionIssue is shared by the acquisition record and profile consumer.
func IsProjectionIssue(code string) bool {
	switch code {
	case "PROVENANCE_MALFORMED", "PROVENANCE_UNSUPPORTED", "PROVENANCE_INVALID_SUBJECTS", "PROVENANCE_INVALID_DEPENDENCY_DIGEST", "PROVENANCE_PREDICATE_INCOMPLETE":
		return true
	}
	return false
}

func (p Inspection) Validate() error {
	if p.Profile != SupportedProfile || len(p.Issues) > 7 || p.Complete != (p.Claim != nil && len(p.Issues) == 0) {
		return errors.New("invalid supported-profile inspection")
	}
	seen := map[string]bool{}
	for _, code := range p.Issues {
		if seen[code] || !IsProjectionIssue(code) && code != "PROFILE_REQUIRED_STRUCTURE" && code != "PROFILE_OPTIONAL_STRUCTURE" {
			return errors.New("invalid profile issue")
		}
		seen[code] = true
	}
	if p.Claim == nil {
		if len(p.Issues) == 0 {
			return errors.New("missing claim without inspection issue")
		}
		return nil
	}
	return validateSupportedProjection(*p.Claim)
}

func validateSupportedProjection(c Reference) error {
	if c.Validate() != nil || len(c.Subjects) > 1024 || c.OriginStatus != OriginUnauthenticated || c.AuthenticationRef != nil || c.ClaimedBuild != nil || c.PredicateType != "https://slsa.dev/provenance/v1" || (c.StatementType != "https://in-toto.io/Statement/v1" && c.StatementType != "https://in-toto.io/Statement/v0.1") {
		return errors.New("invalid supported projection")
	}
	return nil
}
