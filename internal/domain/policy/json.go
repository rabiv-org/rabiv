package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

const (
	MaxPolicyBytes = 1 << 20
	MaxRules       = 128
	MaxParameters  = 128
)

var ErrPolicy = errors.New("invalid build security policy")

// Pinned retains accepted exact bytes and a private typed snapshot. Parsing is
// not authorization: deployment must independently protect the policy path and
// select its administrator-owned bytes before starting a session.
type Pinned struct {
	document Document
	data     []byte
	ref      Reference
}

func (p Pinned) Reference() Reference { return p.ref }
func (p Pinned) Bytes() []byte        { return bytes.Clone(p.data) }
func (p Pinned) Document() Document   { return cloneDocument(p.document) }
func (p Pinned) Valid() bool          { return p.data != nil }

type wireRule struct {
	ID          string          `json:"id"`
	Type        RuleType        `json:"type"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters"`
}

// Decode pins an integer-v1 strict JSON document. It rejects null, aliases,
// duplicates and unknown fields using the same closed-input parser as the
// acquisition boundary; parameters are decoded against their exact rule type.
func Decode(data []byte) (Pinned, error) {
	var wire struct {
		SchemaVersion int        `json:"schema_version"`
		ID            string     `json:"id"`
		Version       string     `json:"version"`
		Rules         []wireRule `json:"rules"`
	}
	if len(data) > MaxPolicyBytes || jsoninput.Decode(data, &wire, true) != nil || wire.SchemaVersion != 1 {
		return Pinned{}, ErrPolicy
	}
	if artifact.ValidateID(wire.ID) != nil || artifact.ValidateID(wire.Version) != nil || len(wire.Rules) == 0 || len(wire.Rules) > MaxRules {
		return Pinned{}, ErrPolicy
	}
	d := Document{ID: wire.ID, Version: wire.Version, Rules: make([]Rule, 0, len(wire.Rules))}
	seen := map[string]bool{}
	for _, w := range wire.Rules {
		if artifact.ValidateID(w.ID) != nil || seen[w.ID] || len(w.Description) > 1024 {
			return Pinned{}, ErrPolicy
		}
		seen[w.ID] = true
		r, err := decodeRule(w)
		if err != nil {
			return Pinned{}, fmt.Errorf("%w: rule %s parameters/type", ErrPolicy, w.ID)
		}
		d.Rules = append(d.Rules, r)
	}
	h := sha256.Sum256(data)
	ref := Reference{ID: d.ID, Version: d.Version, Digest: artifact.Digest{Algorithm: "sha256", Value: hex.EncodeToString(h[:])}}
	return Pinned{document: d, data: bytes.Clone(data), ref: ref}, nil
}

func decodeRule(w wireRule) (Rule, error) {
	r := Rule{ID: w.ID, Type: w.Type, Description: w.Description}
	if len(w.Parameters) == 0 || w.Parameters[0] != '{' {
		return r, ErrPolicy
	}
	switch w.Type {
	case ProcessAllow, ProcessDeny:
		var p struct {
			Executables []string `json:"executables"`
		}
		if jsoninput.Decode(w.Parameters, &p, true) != nil || !validPaths(p.Executables, true) {
			return r, ErrPolicy
		}
		r.Executables = p.Executables
	case TCPAllow, TCPDeny:
		return decodeNetwork(r, w.Parameters)
	case FileWriteDeny:
		var p struct {
			Paths       []string `json:"paths,omitempty"`
			Directories []string `json:"directories,omitempty"`
		}
		if jsoninput.Decode(w.Parameters, &p, true) != nil || !validPaths(p.Paths, false) || !validPaths(p.Directories, false) || len(p.Paths)+len(p.Directories) == 0 {
			return r, ErrPolicy
		}
		r.Paths, r.Directories = p.Paths, p.Directories
	case ArtifactDigest, ProvenanceRequired, ProvenanceComplete, SBOMBinding:
		if jsoninput.Decode(w.Parameters, &struct{}{}, true) != nil {
			return r, ErrPolicy
		}
	default:
		return r, ErrPolicy
	}
	return r, nil
}

func validPaths(paths []string, required bool) bool {
	if len(paths) > MaxParameters || required && len(paths) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, p := range paths {
		if !ValidPath(p) || seen[p] {
			return false
		}
		seen[p] = true
	}
	return true
}

func decodeNetwork(r Rule, data []byte) (Rule, error) {
	var raw struct {
		Destinations []struct {
			CIDR  string   `json:"cidr"`
			Ports []uint16 `json:"ports,omitempty"`
		} `json:"destinations"`
	}
	if jsoninput.Decode(data, &raw, true) != nil || len(raw.Destinations) == 0 || len(raw.Destinations) > MaxParameters {
		return r, ErrPolicy
	}
	for _, d := range raw.Destinations {
		prefix, err := netip.ParsePrefix(d.CIDR)
		if err != nil || d.Ports != nil && (len(d.Ports) == 0 || len(d.Ports) > MaxParameters || slices.Contains(d.Ports, 0)) {
			return r, ErrPolicy
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return r, ErrPolicy
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		r.Destinations = append(r.Destinations, Destination{Prefix: prefix.Masked(), Ports: d.Ports})
	}
	return r, nil
}
