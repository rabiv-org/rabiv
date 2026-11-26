package provenance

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
