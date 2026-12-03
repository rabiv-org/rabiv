package policy

import (
	"net/netip"
	"path"
	"slices"
	"strings"
	"unicode/utf8"
)

// RuleType is the closed observe-only catalog. None of these rules grants release
// authority or changes the Phase 1 baseline/profile reference model.
type RuleType string

const (
	ProcessAllow       RuleType = "process.allow"
	ProcessDeny        RuleType = "process.deny"
	TCPAllow           RuleType = "network.tcp.allow"
	TCPDeny            RuleType = "network.tcp.deny"
	FileWriteDeny      RuleType = "file.write_intent.deny"
	ArtifactDigest     RuleType = "artifact.require_digest_match"
	ProvenanceRequired RuleType = "provenance.require"
	ProvenanceComplete RuleType = "provenance.require_complete"
	SBOMBinding        RuleType = "sbom.require_valid_binding"
)

// Destination matches address AND port. Nil Ports means all valid TCP ports.
// IPv4-mapped IPv6 is normalized to IPv4 for both policy and observations.
type Destination struct {
	Prefix netip.Prefix
	Ports  []uint16
}

// Rule holds only the parameters of its validated Type. It has no priority,
// override, expression, action or security-policy ownership claim.
type Rule struct {
	ID, Description string
	Type            RuleType
	Executables     []string
	Destinations    []Destination
	Paths           []string
	Directories     []string
}

type Document struct {
	ID, Version string
	Rules       []Rule
}

func (t RuleType) Runtime() bool {
	return t == ProcessAllow || t == ProcessDeny || t == TCPAllow || t == TCPDeny || t == FileWriteDeny
}

// ValidPath checks syntax only. It does not resolve a host/container path or
// normalize observed names. Unusable observations must remain uncertain.
func ValidPath(s string) bool {
	if s == "" || len(s) > 4096 || !utf8.ValidString(s) || !path.IsAbs(s) || path.Clean(s) != s {
		return false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}

func (r Rule) MatchesExecutable(s string) bool { return slices.Contains(r.Executables, s) }

func (r Rule) MatchesFile(s string) bool {
	if slices.Contains(r.Paths, s) {
		return true
	}
	for _, dir := range r.Directories {
		if s == dir || strings.HasPrefix(s, strings.TrimSuffix(dir, "/")+"/") {
			return true
		}
	}
	return false
}

func (r Rule) MatchesTCP(addr netip.Addr, port uint16) bool {
	if !addr.IsValid() || addr.Zone() != "" || port == 0 {
		return false
	}
	addr = addr.Unmap()
	for _, d := range r.Destinations {
		if d.Prefix.Contains(addr) && (d.Ports == nil || slices.Contains(d.Ports, port)) {
			return true
		}
	}
	return false
}

func cloneDocument(d Document) Document {
	d.Rules = slices.Clone(d.Rules)
	for i := range d.Rules {
		r := &d.Rules[i]
		r.Executables = slices.Clone(r.Executables)
		r.Paths = slices.Clone(r.Paths)
		r.Directories = slices.Clone(r.Directories)
		r.Destinations = slices.Clone(r.Destinations)
		for j := range r.Destinations {
			r.Destinations[j].Ports = slices.Clone(r.Destinations[j].Ports)
		}
	}
	return d
}
