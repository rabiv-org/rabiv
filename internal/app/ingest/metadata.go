package ingest

import (
	"context"
	"errors"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
)

// FetchMetadata acquires no archive for a runtime-only job. Failure to acquire
// metadata remains an explicit producer outcome in the metadata-only channel.
func FetchMetadata(ctx context.Context, ci CI, out acquire.Sink, id string, job build.Identity, at time.Time, timeout time.Duration) (artifact.ObjectReference, error) {
	var zero artifact.ObjectReference
	if artifact.ValidateID(id) != nil || artifact.ValidateID(id+".metadata") != nil || job.Validate() != nil || build.ValidateTime(at) != nil || timeout <= 0 {
		return zero, errors.New("invalid metadata acquisition request")
	}
	upstream, cancel := context.WithTimeout(ctx, timeout)
	bc, raw, err := ci.Job(upstream, job)
	cancel()
	f := fetched{record: acquire.Job{Version: acquire.Version, Build: build.Context{Identity: job}, RecordedAt: at}}
	if err != nil {
		f.record.Failure = acquire.Failure(err)
	} else {
		if bc.Identity != job || bc.ValidateComplete() != nil {
			return zero, errors.New("CI returned mismatched metadata")
		}
		f.record.Build, f.metadata = bc, raw
	}
	return persist(ctx, out, id, f, true, 0)
}
