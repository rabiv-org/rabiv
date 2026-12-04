package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"testing"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/build"
)

func TestCaptureOutputKeepsCheckpointFramesWhole(t *testing.T) {
	var output bytes.Buffer
	w := &captureOutput{writer: &output}
	var wg sync.WaitGroup
	for _, kind := range []string{"READY", "CHECKPOINT_COMMITTED"} {
		wg.Go(func() {
			for i := range 24 {
				if err := json.NewEncoder(w).Encode(map[string]any{"kind": kind, "sequence": i}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	decoder := json.NewDecoder(&output)
	counts := map[string]int{}
	for {
		var record struct {
			Kind     string
			Sequence int
		}
		err := decoder.Decode(&record)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || record.Sequence < 0 || record.Sequence >= 24 {
			t.Fatalf("partial interleaved frame: %+v %v", record, err)
		}
		counts[record.Kind]++
	}
	if counts["READY"] != 24 || counts["CHECKPOINT_COMMITTED"] != 24 {
		t.Fatalf("missing frames: %v", counts)
	}
}

type firstWriteFailure struct {
	calls int
	short bool
}

func (w *firstWriteFailure) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == 1 {
		if w.short {
			return 0, nil
		}
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

func TestCaptureOutputCannotHideCheckpointOrReadinessWriteFailure(t *testing.T) {
	for _, short := range []bool{false, true} {
		sink := &firstWriteFailure{short: short}
		w := &captureOutput{writer: sink}
		_, err := w.Write([]byte("checkpoint\n"))
		if err == nil {
			t.Fatal("publication write failure ignored")
		}
		if _, next := w.Write([]byte("final ACK\n")); !errors.Is(next, err) || sink.calls != 1 {
			t.Fatalf("final ACK hid earlier failure: %v calls=%d", next, sink.calls)
		}
	}
}

func TestCheckpointInputPinsEvaluationAndCaptureSeparately(t *testing.T) {
	hash := acquire.Hash([]byte("config"))
	c := monitor.Config{HostID: "host", Capture: monitor.CaptureConfig{CheckpointSeconds: 5}, RuntimeRoles: []build.ContainerRole{build.RoleBuild}}
	in := launcher.CheckpointCollectInput{InputHeader: launcher.InputHeader{SessionID: "session", ConfigDigest: hash}, CaptureSequence: 1, Request: verify.RuntimeCheckpointRequest{SessionID: "session", CheckpointID: "evaluation-session-2", Sequence: 2, ConfigDigest: hash, HostID: "host", Roles: c.RuntimeRoles}}
	in.Request.CaptureRef.ID = "checkpoint-session-1"
	if err := validateCheckpointInput(in, c); err != nil {
		t.Fatal("fresh metadata cannot reuse a pinned snapshot", err)
	}
	for _, edit := range []func(*launcher.CheckpointCollectInput){
		func(i *launcher.CheckpointCollectInput) { i.Request.SessionID = "foreign" },
		func(i *launcher.CheckpointCollectInput) { i.Request.CheckpointID = "checkpoint-session-1" },
		func(i *launcher.CheckpointCollectInput) { i.Request.CaptureRef.ID = "checkpoint-foreign-1" },
		func(i *launcher.CheckpointCollectInput) { i.CaptureSequence = 25 },
	} {
		bad := in
		edit(&bad)
		if validateCheckpointInput(bad, c) == nil {
			t.Fatal("foreign or conflicting checkpoint input accepted")
		}
	}
}
