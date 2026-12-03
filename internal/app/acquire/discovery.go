package acquire

import (
	"errors"
	"time"
	"unicode/utf8"

	"github.com/rabiv-org/rabiv/internal/domain/build"
)

// DiscoveryPageSize keeps ten bounded 64 KiB contexts and escaped lifecycle
// metadata below the private 1 MiB ACK envelope.
const DiscoveryPageSize = 10

// DiscoveredJob contains allowlisted CI claims, not authenticated host attribution.
// Missing API timestamps remain nil, including for terminal and very short jobs.
type DiscoveredJob struct {
	Build          build.Context `json:"build"`
	Name           string        `json:"name"`
	Status         string        `json:"status"`
	RunnerID       string        `json:"runner_id,omitempty"`
	RunnerSystemID string        `json:"runner_system_id,omitempty"`
	CreatedAt      *time.Time    `json:"created_at,omitempty"`
	StartedAt      *time.Time    `json:"started_at,omitempty"`
	FinishedAt     *time.Time    `json:"finished_at,omitempty"`
}

func (j DiscoveredJob) Validate() error {
	if j.Build.ValidateComplete() != nil || j.Name == "" || len(j.Name) > 1024 || !utf8.ValidString(j.Name) || j.Status == "" || len(j.Status) > 64 || !utf8.ValidString(j.Status) || len(j.RunnerID) > 128 || len(j.RunnerSystemID) > 128 {
		return errors.New("invalid discovery metadata")
	}
	for _, at := range []*time.Time{j.CreatedAt, j.StartedAt, j.FinishedAt} {
		if at != nil && build.ValidateTime(*at) != nil {
			return errors.New("invalid discovery timestamp")
		}
	}
	if j.StartedAt != nil && j.FinishedAt != nil && j.FinishedAt.Before(*j.StartedAt) {
		return errors.New("contradictory discovery window")
	}
	return nil
}

func (j DiscoveredJob) Terminal() bool {
	switch j.Status {
	case "success", "failed", "canceled", "skipped":
		return true
	default:
		return false
	}
}

type DiscoveryPage struct {
	Jobs     []DiscoveredJob `json:"jobs"`
	NextPage int             `json:"next_page"`
}
