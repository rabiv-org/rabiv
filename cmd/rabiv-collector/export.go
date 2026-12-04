package main

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	"github.com/rabiv-org/rabiv/internal/adapters/tetragon"
	"github.com/rabiv-org/rabiv/internal/app/collect"
)

func runCaptureSession(ctx context.Context, args []string, out io.Writer) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return launcher.ErrUnauthorized
	}
	var in launcher.CaptureInput
	if err := launcher.ReadRoleInput(args, &in); err != nil {
		return err
	}
	c, err := in.Config()
	if err != nil {
		return err
	}
	o := captureOptions{channel: in.OutputChannel, dockerSocket: in.DockerSocket, capture: collect.CaptureConfig{ID: in.ID, HostID: c.HostID, BootID: in.BootID, Duration: time.Duration(c.Capture.DurationSeconds) * time.Second, InventoryInterval: time.Second, MaxBytes: c.Capture.MaxBytes, MaxRecords: c.Capture.MaxRecords}}
	sink, boot, err := prepareCapture(o)
	if err != nil {
		return err
	}
	defer func() { _ = sink.Close() }()
	o.capture.BootID = boot
	exportCtx, cancel := context.WithTimeout(ctx, time.Duration(c.Capture.DurationSeconds+45)*time.Second)
	defer cancel()
	export, err := tetragon.OpenExport(exportCtx, in.TetraBinary, in.TetragonAddress)
	if err != nil {
		return err
	}
	captureErr := captureSource(ctx, o, export.Pipe, sink, out)
	return errors.Join(captureErr, export.Close())
}
