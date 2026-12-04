package provenance

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

func completeStatement() string {
	return fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","subject":[{"name":"dist/app","digest":{"sha256":%q}}],"predicate":{"buildDefinition":{"buildType":"https://ci.example/build","externalParameters":{}},"runDetails":{"builder":{"id":"https://ci.example/runner"}}}}`, strings.Repeat("a", 64))
}

func inspectText(s string) (bool, bool, []string) {
	p := (Parser{}).Inspect([]byte(s), artifact.ObjectReference{ID: "raw", Digest: acquire.Hash([]byte(s))})
	return p.Claim != nil, p.Complete, p.Issues
}

func TestSupportedProvenanceProfile(t *testing.T) {
	base := completeStatement()
	for _, s := range []string{
		base,
		strings.Replace(base, "Statement/v1", "Statement/v0.1", 1),
		strings.Replace(base, `"externalParameters":{}`, `"externalParameters":{},"internalParameters":null,"resolvedDependencies":[]`, 1),
		strings.Replace(base, `"builder":{"id":"https://ci.example/runner"}`, `"builder":{"id":"https://ci.example/runner"},"metadata":{"invocationId":"x","startedOn":"2026-01-01T00:00:00+01:00","finishedOn":"2026-01-01T00:00:00Z"},"newExtension":{"future":[null,"x"]}`, 1),
		strings.Replace(base, `"externalParameters":{}`, `"externalParameters":{},"resolvedDependencies":[{"uri":"git+https://ci.example/source","digest":{"sha1":"unverified-algorithm"}}]`, 1),
	} {
		supported, complete, issues := inspectText(s)
		if !supported || !complete || len(issues) != 0 {
			t.Fatalf("supported profile/extension rejected: %v", issues)
		}
	}
}

func TestProfileCompletenessIsNotPresenceOrAuthentication(t *testing.T) {
	base := completeStatement()
	for _, s := range []string{
		strings.Replace(base, `"externalParameters":{}`, `"externalParameters":[]`, 1),
		strings.Replace(base, `"buildType":"https://ci.example/build",`, "", 1),
		strings.Replace(base, `"runDetails":{"builder":{"id":"https://ci.example/runner"}}`, `"runDetails":{}`, 1),
		strings.Replace(base, `"externalParameters":{}`, `"externalParameters":{},"internalParameters":{"x":1},"resolvedDependencies":{"wrong":"type"}`, 1),
		strings.Replace(base, `"externalParameters":{}`, `"externalParameters":{},"resolvedDependencies":[{"digest":{"sha256":"`+strings.Repeat("b", 40)+`"}}]`, 1),
		strings.Replace(base, `"builder":{"id":"https://ci.example/runner"}`, `"builder":{"id":"https://ci.example/runner"},"metadata":{"startedOn":"2026-01-02T00:00:00Z","finishedOn":"2026-01-01T00:00:00Z"}`, 1),
		strings.Replace(base, `"builder":{"id":"https://ci.example/runner"}`, `"builder":{"id":"https://ci.example/runner"},"metadata":{"startedOn":"bad time"}`, 1),
	} {
		supported, complete, issues := inspectText(s)
		if !supported || complete || len(issues) == 0 {
			t.Fatalf("incomplete profile discarded independent subjects or claimed complete: %s %v", s, issues)
		}
	}
	s := strings.Replace(base, `"resolvedDependencies":[]`, "", 1)
	p := (Parser{}).Inspect([]byte(s), artifact.ObjectReference{ID: "raw", Digest: acquire.Hash([]byte(s))})
	if p.Claim.OriginStatus != "UNAUTHENTICATED" || p.Claim.ClaimedBuild != nil || p.Claim.AuthenticationRef != nil {
		t.Fatal("profile supplied independent origin or fabricated source identity")
	}
	wrongType := strings.Replace(base, `"externalParameters":{}`, `"externalParameters":{},"resolvedDependencies":{"wrong":"type"}`, 1)
	_, _, issues := inspectText(wrongType)
	if slices.Contains(issues, "PROVENANCE_INVALID_DEPENDENCY_DIGEST") {
		t.Fatal("a descriptor type failure fabricated a specific SHA-256 diagnostic")
	}
}
