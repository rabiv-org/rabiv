package provenance

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	domain "github.com/rabiv-org/rabiv/internal/domain/provenance"
)

// Inspect applies only RABIV's SLSA v1.2-based supported profile. Unknown
// extensions remain in the exact raw object. Build-type-specific parameters,
// source semantics, signatures and builder trust are deliberately not assessed.
func (p Parser) Inspect(data []byte, ref artifact.ObjectReference) domain.Inspection {
	claim, issues := p.Parse(data, ref)
	r := domain.Inspection{Profile: domain.SupportedProfile, Claim: claim, Issues: issues}
	if claim == nil {
		return r
	}
	var envelope map[string]json.RawMessage
	if json.Unmarshal(data, &envelope) != nil {
		return r
	}
	predicate, ok := object(envelope["predicate"])
	definition, def := object(predicate["buildDefinition"])
	details, run := object(predicate["runDetails"])
	if !ok || !def || !run || !typeURI(definition["buildType"]) || !requiredObject(definition["externalParameters"]) || !validBuilder(details["builder"]) {
		r.Issues = append(r.Issues, "PROFILE_REQUIRED_STRUCTURE")
	}
	if !optionalObject(definition["internalParameters"]) || !validDependencies(predicate["buildDefinition"], false) || !validMetadata(details["metadata"]) {
		r.Issues = append(r.Issues, "PROFILE_OPTIONAL_STRUCTURE")
	}
	r.Complete = len(r.Issues) == 0
	return r
}

func object(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	err := json.Unmarshal(raw, &m)
	return m, err == nil && m != nil
}

func requiredObject(raw json.RawMessage) bool {
	_, ok := object(raw)
	return ok
}

// Optional upstream values may be omitted/null/empty. Mandatory profile fields
// still require the declared object/string type and nonempty identifiers.
func unset(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) == 0 || bytes.Equal(raw, []byte("null")) || bytes.Equal(raw, []byte(`""`)) || bytes.Equal(raw, []byte("{}")) || bytes.Equal(raw, []byte("[]"))
}

func optionalObject(raw json.RawMessage) bool { return unset(raw) || requiredObject(raw) }

func typeURI(raw json.RawMessage) bool {
	var s string
	if json.Unmarshal(raw, &s) != nil || s == "" || len(s) > 4096 || strings.ContainsAny(s, " \r\n\t\x00") {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.IsAbs() && u.User == nil
}

func validBuilder(raw json.RawMessage) bool {
	b, ok := object(raw)
	return ok && typeURI(b["id"])
}

func validDependencies(raw json.RawMessage, digestOnly bool) bool {
	definition, ok := object(raw)
	if !ok {
		return digestOnly || unset(raw)
	}
	raw = definition["resolvedDependencies"]
	if unset(raw) {
		return true
	}
	var dependencies []map[string]json.RawMessage
	if json.Unmarshal(raw, &dependencies) != nil || len(dependencies) > 1024 {
		return digestOnly
	}
	for _, d := range dependencies {
		if d == nil && !digestOnly || !validDescriptor(d, digestOnly) {
			return false
		}
	}
	return true
}

func validDescriptor(d map[string]json.RawMessage, digestOnly bool) bool {
	if !validDigestClaims(d["digest"], digestOnly) {
		return false
	}
	if digestOnly {
		return true
	}
	var name string
	if !unset(d["name"]) && json.Unmarshal(d["name"], &name) != nil {
		return false
	}
	return (unset(d["uri"]) || typeURI(d["uri"])) && optionalObject(d["annotations"])
}

func validDigestClaims(raw json.RawMessage, digestOnly bool) bool {
	if unset(raw) {
		return true
	}
	m, ok := object(raw)
	if !ok {
		return digestOnly // A wrong descriptor type is not a known SHA-256 mismatch.
	}
	for algorithm, value := range m {
		var s string
		if algorithm == "sha256" {
			if json.Unmarshal(value, &s) != nil || (artifact.Digest{Algorithm: algorithm, Value: s}).Validate() != nil {
				return false
			}
		} else if !digestOnly && json.Unmarshal(value, &s) != nil {
			return false
		}
	}
	return true
}

func validMetadata(raw json.RawMessage) bool {
	if unset(raw) {
		return true
	}
	m, ok := object(raw)
	if !ok {
		return false
	}
	var id string
	if !unset(m["invocationId"]) && json.Unmarshal(m["invocationId"], &id) != nil {
		return false
	}
	start, ok := optionalTimestamp(m["startedOn"])
	end, valid := optionalTimestamp(m["finishedOn"])
	return ok && valid && (start.IsZero() || end.IsZero() || !end.Before(start))
}

func optionalTimestamp(raw json.RawMessage) (time.Time, bool) {
	if unset(raw) {
		return time.Time{}, true
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}
