package main

import (
	"context"
	"encoding/json"
	"io"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
)

func runFinalizeSession(ctx context.Context, args []string, out io.Writer) error {
	var in launcher.FinalizationInput
	if err := launcher.ReadRoleInput(args, &in); err != nil {
		return err
	}
	c, err := in.Config()
	if err != nil {
		return err
	}
	selected := c.SelectionFor(in.Job.Name)
	if in.Job.Validate() != nil || selected == nil || !selected.Equal(in.Selection) || in.JobRef.Validate() != nil {
		return monitor.ErrRequest
	}
	selection, err := json.Marshal(in.Selection)
	if err != nil {
		return monitor.ErrRequest
	}
	request := []string{"--fetch-channel", in.FetchChannel, "--worker-channel", in.WorkerChannel, "--output-channel", in.OutputChannel, "--id", in.ID, "--workflow-id", in.WorkflowID, "--group-id", in.GroupID, "--job-ref", in.JobRef.ID + "@" + in.JobRef.Digest.Value, "--selection-json", string(selection)}
	if in.WorkerRef != nil {
		if in.WorkerRef.Validate() != nil {
			return monitor.ErrRequest
		}
		request = append(request, "--worker-ref", in.WorkerRef.ID+"@"+in.WorkerRef.Digest.Value)
	}
	return runFinalize(ctx, request, out)
}
