package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
)

func TestSessionTargetMetadataBinding(t *testing.T) {
	id := build.Identity{Provider: build.GitLab, Instance: "https://ci.example", ProjectID: "6", JobID: "21"}
	j := acquire.Job{Version: acquire.Version, Build: build.Context{Identity: id, PipelineID: "9", Source: &build.SourceRevision{RepositoryURI: "https://ci.example/project", CommitSHA: strings.Repeat("a", 40)}}, RecordedAt: time.Now().UTC(), Metadata: &artifact.ObjectReference{ID: "metadata", Digest: acquire.Hash([]byte("metadata"))}}
	raw, _ := json.Marshal(j)
	ref := artifact.ObjectReference{ID: "snapshot", Digest: acquire.Hash(raw)}
	store := targetObjects{"snapshot": raw}
	target := launcher.MetadataTarget{Reference: ref, Build: id, WorkflowID: "workflow", ManifestID: "manifest"}
	if result, err := sessionTargets(context.Background(), store, []launcher.MetadataTarget{target}); err != nil || len(result) != 1 || result[0].Build.Identity != id {
		t.Fatalf("positive binding: %+v %v", result, err)
	}
	wrong := target
	wrong.Build.JobID = "99"
	if _, err := sessionTargets(context.Background(), store, []launcher.MetadataTarget{wrong}); err == nil {
		t.Fatal("accepted cross-job metadata")
	}
	j.ArtifactsRequested = true
	j.Failure = &v1.Failure{Code: v1.InputUnavailable}
	raw, _ = json.Marshal(j)
	store["snapshot"] = raw
	target.Reference.Digest = acquire.Hash(raw)
	if _, err := sessionTargets(context.Background(), store, []launcher.MetadataTarget{target}); err == nil {
		t.Fatal("accepted artifact-bearing metadata channel")
	}
}
