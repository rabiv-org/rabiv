package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
)

func policyJSON(rules string) []byte {
	return []byte(`{"schema_version":1,"id":"baseline","version":"1.0","rules":[` + rules + `]}`)
}

func TestTypedCatalogAndExactBytePin(t *testing.T) {
	rules := []string{
		`{"id":"p1","type":"process.allow","parameters":{"executables":["/bin/sh"]}}`,
		`{"id":"p2","type":"process.deny","parameters":{"executables":["/bin/bad"]}}`,
		`{"id":"n1","type":"network.tcp.allow","parameters":{"destinations":[{"cidr":"10.0.0.0/24"}]}}`,
		`{"id":"n2","type":"network.tcp.deny","parameters":{"destinations":[{"cidr":"::ffff:10.0.0.1/128","ports":[443]}]}}`,
		`{"id":"f","type":"file.write_intent.deny","parameters":{"directories":["/etc/ssh"]}}`,
		`{"id":"a","type":"artifact.require_digest_match","parameters":{}}`,
		`{"id":"p","type":"provenance.require","parameters":{}}`,
		`{"id":"c","type":"provenance.require_complete","parameters":{}}`,
		`{"id":"s","type":"sbom.require_valid_binding","parameters":{}}`,
	}
	data := append(policyJSON(strings.Join(rules, ",")), '\n')
	want := bytes.Clone(data)
	p, err := Decode(data)
	if err != nil || !p.Valid() || len(p.Document().Rules) != 9 {
		t.Fatalf("catalog rejected: %v", err)
	}
	h := sha256.Sum256(want)
	if p.Reference().Digest.Value != hex.EncodeToString(h[:]) {
		t.Fatal("policy digest did not pin original whitespace")
	}
	data[0] = 'x'
	view := p.Document()
	view.Rules[0].Executables[0] = "/changed"
	view.Rules[3].Destinations[0].Ports[0] = 1
	copyBytes := p.Bytes()
	copyBytes[0] = 'x'
	if !bytes.Equal(p.Bytes(), want) || p.Document().Rules[0].Executables[0] != "/bin/sh" || p.Document().Rules[3].Destinations[0].Ports[0] != 443 {
		t.Fatal("pinned policy was mutable through an exported view")
	}
	if (Pinned{}).Valid() {
		t.Fatal("zero policy accepted")
	}
}

func TestPolicyStrictnessAndParameterBounds(t *testing.T) {
	valid := `{"id":"p","type":"process.allow","parameters":{"executables":["/bin/sh"]}}`
	for _, rules := range []string{
		"", valid + "," + valid,
		`{"id":"p","type":"unknown","parameters":{}}`,
		`{"id":"p","type":"process.allow"}`,
		`{"id":"p","type":"process.allow","parameters":null}`,
		`{"id":"p","type":"process.allow","parameters":{"executables":[]}}`,
		`{"id":"p","type":"process.allow","parameters":{"executables":["sh"]}}`,
		`{"id":"p","type":"process.allow","parameters":{"executables":["/a/../b"]}}`,
		`{"id":"p","type":"process.allow","parameters":{"executables":["/bin/sh"],"override":true}}`,
		`{"id":"p","type":"process.allow","parameters":{"Executables":["/bin/sh"]}}`,
		`{"id":"p","type":"process.allow","parameters":{"executables":["/bin/sh"],"executables":["/bin/bad"]}}`,
		`{"id":"p","type":"process.allow","parameters":{"executables":["/bin/\ud800"]}}`,
		`{"id":"p","type":"artifact.require_digest_match","parameters":{"enabled":false}}`,
		`{"id":"p","type":"file.write_intent.deny","parameters":{}}`,
		`{"id":"p","type":"network.tcp.allow","parameters":{"destinations":[{"cidr":"example.com","ports":[443]}]}}`,
		`{"id":"p","type":"network.tcp.allow","parameters":{"destinations":[{"cidr":"10.0.0.0/24","ports":[]}]}}`,
		`{"id":"p","type":"network.tcp.allow","parameters":{"destinations":[{"cidr":"10.0.0.0/24","ports":[0]}]}}`,
		`{"id":"p","type":"network.tcp.allow","parameters":{"destinations":[{"cidr":"10.0.0.0/24","ports":[65536]}]}}`,
		`{"id":"p","type":"network.tcp.allow","parameters":{"destinations":[{"cidr":"10.0.0.0/24","ports":[1.5]}]}}`,
		strings.Repeat(valid+",", MaxRules) + valid,
	} {
		if _, err := Decode(policyJSON(rules)); err == nil {
			t.Fatalf("invalid rule accepted: %.180s", rules)
		}
	}
	for _, data := range [][]byte{
		append(policyJSON(valid), []byte(`{}`)...),
		bytes.Replace(policyJSON(valid), []byte(`"schema_version":1`), []byte(`"schema_version":2`), 1),
		bytes.Replace(policyJSON(valid), []byte(`"schema_version":1`), []byte(`"schema_version":"1"`), 1),
		append([]byte{0xff}, policyJSON(valid)...),
		bytes.Repeat([]byte(" "), MaxPolicyBytes+1),
	} {
		if _, err := Decode(data); err == nil {
			t.Fatal("invalid envelope accepted")
		}
	}
}

func TestExactRuntimeMatching(t *testing.T) {
	file := Rule{Paths: []string{"/tmp/owned"}, Directories: []string{"/etc/ssh"}}
	for _, tc := range []struct {
		path string
		want bool
	}{{"/etc/ssh", true}, {"/etc/ssh/key", true}, {"/etc/ssh-backup/key", false}, {"/tmp/owned", true}, {"/tmp/owned/x", false}} {
		if file.MatchesFile(tc.path) != tc.want {
			t.Fatalf("directory boundary: %s", tc.path)
		}
	}
	process := Rule{Executables: []string{"/usr/bin/go"}}
	if !process.MatchesExecutable("/usr/bin/go") || process.MatchesExecutable("go") || process.MatchesExecutable("/usr/bin/GO") {
		t.Fatal("executable matching normalized or used basename")
	}
	p, err := Decode(policyJSON(`{"id":"n","type":"network.tcp.deny","parameters":{"destinations":[{"cidr":"::ffff:10.0.0.1/128","ports":[443]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	rule := p.Document().Rules[0]
	if !rule.MatchesTCP(netip.MustParseAddr("10.0.0.1"), 443) || !rule.MatchesTCP(netip.MustParseAddr("::ffff:10.0.0.1"), 443) || rule.MatchesTCP(netip.MustParseAddr("10.0.0.1"), 80) {
		t.Fatal("address/port conjunction or mapped address semantics changed")
	}
}
