package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	input "github.com/rabiv-org/rabiv/internal/adapters/storage/input"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/platform/process"
)

var errSessionMetadata = errors.New("invalid bound session metadata")

func runProcessSession(ctx context.Context, args []string, out io.Writer) error {
	var in launcher.CollectInput
	if err := launcher.ReadRoleInput(args, &in); err != nil {
		return err
	}
	c, err := in.Config()
	if err != nil {
		return err
	}
	source, metadata, sink, err := processingStores(in.CaptureChannel, in.MetadataChannel, in.OutputChannel)
	if err != nil {
		return err
	}
	defer func() { _ = sink.Close(); _ = metadata.Close(); _ = source.Close() }()
	targets, err := sessionTargets(ctx, metadata, in.Targets)
	if err != nil {
		return err
	}
	results, produceErr := collect.ProduceBatch(ctx, source, sink, collect.BatchRequest{Capture: in.CaptureRef, Targets: targets, ID: in.ID, RunnerSystemID: c.GitLab.RunnerSystemID, HostID: c.HostID, BootID: in.BootID, At: time.Now().UTC(), MaxCapture: c.Capture.MaxBytes})
	if len(results) == 0 {
		return errors.Join(errSessionMetadata, produceErr)
	}
	return errors.Join(produceErr, json.NewEncoder(out).Encode(launcher.BatchACK{Results: results}))
}

func processingStores(capture, fetch, output string) (*input.Store, *input.Store, *input.Store, error) {
	cc, err := input.LoadConfig(capture)
	if err != nil {
		return nil, nil, nil, err
	}
	fc, err := input.LoadConfig(fetch)
	if err != nil {
		return nil, nil, nil, err
	}
	oc, err := input.LoadConfig(output)
	if err != nil {
		return nil, nil, nil, err
	}
	if err = process.Check(oc.WriterUID, oc.WriterGID, []int{cc.ReaderGID, fc.ReaderGID, oc.ReaderGID}); err != nil {
		return nil, nil, nil, err
	}
	a, err := input.OpenReader(cc)
	if err != nil {
		return nil, nil, nil, err
	}
	b, err := input.OpenReader(fc)
	if err != nil {
		_ = a.Close()
		return nil, nil, nil, err
	}
	o, err := input.OpenWriter(oc)
	if err != nil {
		_ = a.Close()
		_ = b.Close()
		return nil, nil, nil, err
	}
	return a, b, o, nil
}

func sessionTargets(ctx context.Context, source acquire.Source, rows []launcher.MetadataTarget) ([]collect.Target, error) {
	if len(rows) == 0 || len(rows) > 1024 {
		return nil, errSessionMetadata
	}
	targets := make([]collect.Target, 0, len(rows))
	var budget correlate.TargetBudget
	for _, t := range rows {
		b, err := source.Get(ctx, t.Reference, 1<<20)
		if err != nil {
			return nil, err
		}
		j, err := acquire.DecodeJob(b)
		if err != nil || j.ArtifactsRequested || j.Build.Identity != t.Build || budget.Add(j.Build) != nil {
			return nil, errSessionMetadata
		}
		targets = append(targets, collect.Target{Build: j.Build, WorkflowID: t.WorkflowID, ManifestID: t.ManifestID})
	}
	return targets, nil
}
