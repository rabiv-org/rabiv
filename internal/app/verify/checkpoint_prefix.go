package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"

	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

// RuntimePrefix pins accumulated normalized observations independently of
// changing attribution metadata. JSON escapes newlines within event strings.
type RuntimePrefix struct {
	Count  int             `json:"count"`
	Digest artifact.Digest `json:"digest"`
}

func (p RuntimePrefix) validate() error {
	if p.Count < 0 || p.Count > MaxCheckpointRecords || p.Digest.Validate() != nil {
		return ErrCheckpoint
	}
	return nil
}

func runtimePrefixes(ctx context.Context, record runtimeRecord, counts []int) (map[int]artifact.Digest, error) {
	events := record.Result.Events
	wanted := make(map[int]bool, len(counts))
	last := 0
	for _, count := range counts {
		if count < 0 || count > len(events) {
			return nil, ErrCheckpoint
		}
		wanted[count] = true
		last = max(last, count)
	}
	result := make(map[int]artifact.Digest, len(wanted))
	h := sha256.New()
	_, _ = h.Write([]byte("rabiv-runtime-event-prefix/v1\n"))
	if record.Uncertainty != nil && record.Uncertainty.HostPIDNamespace.Inum != 0 {
		n := record.Uncertainty.HostPIDNamespace
		// Object IDs change per checkpoint; the host/boot witness must remain
		// identical across prefixes and final evidence. Legacy hashes stay intact.
		n.CaptureID = ""
		_, _ = h.Write([]byte("host-pid-namespace/v1\n"))
		if err := jsonv2.MarshalWrite(h, n, json.DefaultOptionsV1()); err != nil {
			return nil, err
		}
		_, _ = h.Write([]byte{'\n'})
	}
	if wanted[0] {
		result[0] = artifact.Digest{Algorithm: "sha256", Value: hex.EncodeToString(h.Sum(nil))}
	}
	for i := range last {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := jsonv2.MarshalWrite(h, events[i].Event, json.DefaultOptionsV1()); err != nil {
			return nil, err
		}
		_, _ = h.Write([]byte{'\n'})
		if wanted[i+1] {
			result[i+1] = artifact.Digest{Algorithm: "sha256", Value: hex.EncodeToString(h.Sum(nil))}
		}
	}
	return result, nil
}

func validateCheckpointPrefixes(prefixes []RuntimePrefix) error {
	if len(prefixes) > MaxCheckpointCount {
		return ErrCheckpoint
	}
	seen := map[int]artifact.Digest{}
	for _, p := range prefixes {
		previous, ok := seen[p.Count]
		if p.validate() != nil || ok && previous != p.Digest {
			return ErrCheckpoint
		}
		seen[p.Count] = p.Digest
	}
	return nil
}

func matchCheckpointPrefixes(ctx context.Context, record runtimeRecord, prefixes []RuntimePrefix) bool {
	counts := make([]int, len(prefixes))
	for i, prefix := range prefixes {
		counts[i] = prefix.Count
	}
	actual, err := runtimePrefixes(ctx, record, counts)
	if err != nil {
		return false
	}
	for _, p := range prefixes {
		if actual[p.Count] != p.Digest {
			return false
		}
	}
	return true
}
