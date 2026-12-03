package main

import (
	"context"
	"encoding/json"
	"io"
	"slices"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/verify"
)

func runCheckpointAssessment(ctx context.Context, args []string, out io.Writer) error {
	var in launcher.CheckpointAssessInput
	if err := launcher.ReadRoleInput(args, &in); err != nil {
		return err
	}
	c, err := in.Config()
	if err != nil || c.Capture.CheckpointSeconds == 0 || in.Request.SessionID != in.SessionID || in.Request.ConfigDigest != in.ConfigDigest || in.Request.HostID != c.HostID || !slices.Equal(in.Request.Roles, c.RuntimeRoles) {
		return monitor.ErrRequest
	}
	common := launcher.AssessmentInput{InputHeader: in.InputHeader, PolicyPath: in.PolicyPath, PolicyDigest: in.Request.PolicyDigest, RuntimeChannel: in.RuntimeChannel, StaticChannel: in.StaticChannel, ReportChannel: in.ReportChannel}
	pinned, err := assessmentPolicy(common)
	if err != nil {
		return err
	}
	runtime, static, reports, err := openAssessmentStores(common)
	if err != nil {
		return err
	}
	defer func() { _ = runtime.Close(); _ = static.Close(); _ = reports.Close() }()
	result, err := verify.EvaluateRuntimeCheckpoint(ctx, runtime, in.Request, pinned)
	if err != nil {
		return err
	}
	ref, err := verify.PutCheckpointResult(ctx, reports, result)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(launcher.CheckpointACK{Reference: ref, Alerts: result.Alerts, Prefix: &result.Prefix})
}
