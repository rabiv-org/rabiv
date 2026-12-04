package main

import (
	"context"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"time"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/verify"
)

func runProcessCheckpoint(ctx context.Context, args []string, out io.Writer) error {
	var in launcher.CheckpointCollectInput
	if err := launcher.ReadRoleInput(args, &in); err != nil {
		return err
	}
	c, err := in.Config()
	if err != nil || validateCheckpointInput(in, c) != nil {
		return monitor.ErrRequest
	}
	q := in.Request
	targets, err := checkpointTargets(q, c)
	if err != nil {
		return err
	}
	source, metadata, sink, err := processingStores(in.CaptureChannel, in.MetadataChannel, in.OutputChannel)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close(); _ = metadata.Close(); _ = sink.Close() }()
	ref, err := collect.ProduceCheckpoint(ctx, source, sink, collect.BatchRequest{Capture: q.CaptureRef, Targets: targets, ID: "runtime-" + q.CheckpointID, RunnerSystemID: c.GitLab.RunnerSystemID, HostID: c.HostID, BootID: q.BootID, At: time.Now().UTC(), MaxCapture: collect.MaxCheckpointCaptureBytes})
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(launcher.CheckpointACK{Reference: ref})
}

func validateCheckpointInput(in launcher.CheckpointCollectInput, c monitor.Config) error {
	q := in.Request
	if c.Capture.CheckpointSeconds == 0 || q.SessionID != in.SessionID || q.ConfigDigest != in.ConfigDigest || q.HostID != c.HostID || !slices.Equal(q.Roles, c.RuntimeRoles) {
		return monitor.ErrRequest
	}
	if q.Sequence <= 0 || q.Sequence > collect.MaxCheckpoints || q.CheckpointID != "evaluation-"+q.SessionID+"-"+strconv.Itoa(q.Sequence) {
		return monitor.ErrRequest
	}
	if in.CaptureSequence <= 0 || in.CaptureSequence > collect.MaxCheckpoints || q.CaptureRef.ID != "checkpoint-"+q.SessionID+"-"+strconv.Itoa(in.CaptureSequence) {
		return monitor.ErrRequest
	}
	return nil
}

func checkpointTargets(q verify.RuntimeCheckpointRequest, c monitor.Config) ([]collect.Target, error) {
	if len(q.Targets) == 0 || len(q.Targets) > 1024 {
		return nil, monitor.ErrRequest
	}
	targets := make([]collect.Target, 0, len(q.Targets))
	for _, target := range q.Targets {
		j := target.Job
		if j.Validate() != nil || j.Build.Identity.Instance != c.GitLab.Instance || j.Build.Identity.ProjectID != c.GitLab.ProjectID {
			return nil, monitor.ErrRequest
		}
		if target.Binding == "MATCHED" && (j.RunnerID != c.GitLab.RunnerID || j.RunnerSystemID != c.GitLab.RunnerSystemID) {
			return nil, monitor.ErrRequest
		}
		targets = append(targets, collect.Target{Build: j.Build, WorkflowID: "workflow-" + target.Handle, ManifestID: "evidence-" + target.Handle})
	}
	return targets, nil
}
