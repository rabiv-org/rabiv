package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"sync"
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
	o.capture.HostPIDNamespace = confirmedPIDNamespace(in, c.HostID, boot, selfPIDNamespace(os.Readlink))
	// READY, checkpoint descriptors and the final ACK share one framed output.
	locked := &captureOutput{writer: out}
	out = locked
	if interval := c.Capture.CheckpointInterval(); interval > 0 {
		o.capture.Checkpoints = &collect.CheckpointConfig{Interval: interval,
			Publish: func(ctx context.Context, snapshot collect.Snapshot) error {
				value := snapshot.Capture
				value.CaptureID = "checkpoint-" + in.SessionID + "-" + strconv.Itoa(snapshot.Sequence)
				ref, err := collect.StoreCapture(ctx, sink, value, collect.MaxCheckpointCaptureBytes)
				if err != nil {
					return err
				}
				return json.NewEncoder(out).Encode(launcher.CheckpointNotice{State: "CHECKPOINT_COMMITTED", Sequence: snapshot.Sequence, Reference: &ref, Window: &value.Window, Events: len(value.Events), Containers: len(value.Containers)})
			},
			Completed: func(stats collect.CheckpointStats) {
				// Failure of this channel is also observed by the terminal ACK.
				_ = json.NewEncoder(out).Encode(launcher.CheckpointNotice{State: "CHECKPOINT_STATS", Stats: &stats})
			},
		}
	}
	exportCtx, cancel := context.WithTimeout(ctx, time.Duration(c.Capture.DurationSeconds+45)*time.Second)
	defer cancel()
	export, err := tetragon.OpenExport(exportCtx, in.TetraBinary, in.TetragonAddress)
	if err != nil {
		return err
	}
	captureErr := captureSource(ctx, o, export, sink, out)
	return errors.Join(captureErr, export.Close())
}

// Role/config and actual boot preflight precede this check. A readable self
// namespace alone cannot establish host identity. Missing or conflicting input
// leaves the capture usable but disables the optional host-exclusion guard.
func confirmedPIDNamespace(in launcher.CaptureInput, host, boot string, self uint32) uint32 {
	w := in.HostPIDNamespace
	if self == 0 || self != w.Inum || host == "" || boot == "" || in.SessionID == "" || w.HostID != host || w.BootID != boot || in.BootID != boot || in.ID != "capture-"+in.SessionID || w.CaptureID != in.ID {
		return 0
	}
	return self
}

type captureOutput struct {
	mu     sync.Mutex
	writer io.Writer
	err    error
}

func (w *captureOutput) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return 0, w.err
	}
	n, err := w.writer.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	w.err = err
	return n, err
}
