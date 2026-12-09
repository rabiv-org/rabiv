package ingest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/domain/build"
)

type metadataCI struct {
	fakeCI
	artifactCalls int
}

func (c *metadataCI) Artifacts(context.Context, build.Identity) ([]byte, error) {
	c.artifactCalls++
	return nil, errors.New("must not fetch artifacts")
}

func TestRuntimeOnlyFetchDoesNotAcquireArtifacts(t *testing.T) {
	id := build.Identity{Provider: build.GitLab, Instance: "https://ci.example", ProjectID: "8", JobID: "22"}
	for _, upstream := range []error{nil, errors.New("upstream unavailable")} {
		ci := &metadataCI{fakeCI: fakeCI{id: id, fail: upstream}}
		out := &memory{}
		ref, err := FetchMetadata(context.Background(), ci, out, "metadata-job", id, time.Now().UTC(), time.Second)
		if err != nil || ci.artifactCalls != 0 {
			t.Fatalf("unexpected artifact acquisition: %d %v", ci.artifactCalls, err)
		}
		j, err := acquire.DecodeJob(out.data[ref.ID])
		if err != nil || j.ArtifactsRequested || j.Archive != nil || (j.Failure != nil) != (upstream != nil) {
			t.Fatalf("metadata outcome: %+v %v", j, err)
		}
	}
}
