package launcher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

var ErrRole = errors.New("restricted role operation failed")

type roleManager struct {
	deployment       Deployment
	config           monitor.Config
	bootID           string
	hostPIDNamespace uint32
}

type unitReceipt struct {
	Unit       string            `json:"unit"`
	Marker     string            `json:"marker"`
	Session    string            `json:"session"`
	BootID     string            `json:"boot_id"`
	Operation  monitor.Operation `json:"operation"`
	RecordedAt time.Time         `json:"recorded_at"`
}

func (m *roleManager) receipt(r unitReceipt, phase string) error {
	base, err := openBase(m.deployment.StateRoot, 0700)
	if err != nil {
		return err
	}
	defer func() { _ = base.Close() }()
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeExclusive(base, r.Marker+"."+phase+".json", b, 0600)
}

func (m *roleManager) run(ctx context.Context, i roleInvocation, notify func(monitor.Reply)) ([]byte, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, ErrUnauthorized
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	executable, args, err := m.deployment.roleCommand(i)
	if err != nil {
		return nil, err
	}
	timeout := m.deployment.ProcessingLimits.TimeoutSeconds
	if i.Operation == monitor.StartCapture {
		timeout = m.config.Capture.DurationSeconds + 30
	}
	props, err := m.deployment.roleProperties(i, timeout)
	if err != nil {
		return nil, err
	}
	r := unitReceipt{Unit: opaque("rabiv-role"), Marker: opaque("owned"), Session: i.Layout.ID, BootID: m.bootID, Operation: i.Operation, RecordedAt: time.Now().UTC()}
	pre, err := readUnit(ctx, systemctl, r.Unit+".service")
	if err != nil || pre.load != "not-found" {
		return nil, ErrBusy
	}
	if err = m.receipt(r, "start"); err != nil {
		return nil, err
	}
	return m.launch(ctx, i, r, executable, args, props, timeout, notify)
}

func (m *roleManager) launch(ctx context.Context, i roleInvocation, r unitReceipt, executable string, args, props []string, timeout int, notify func(monitor.Reply)) ([]byte, error) {
	// Keep the systemd client alive during graceful cancellation so a Collector
	// can commit and acknowledge accepted observations before its unit stops.
	hard, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Duration(timeout+45)*time.Second)
	defer cancel()
	argv := []string{"--quiet", "--wait", "--collect", "--pipe", "--service-type=exec", "--unit=" + r.Unit, "--property=SyslogIdentifier=" + r.Marker}
	for _, property := range props {
		argv = append(argv, "--property="+property)
	}
	argv = append(argv, executable)
	argv = append(argv, args...)
	cmd := exec.CommandContext(hard, "/usr/bin/systemd-run", argv...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.WaitDelay = 5 * time.Second
	cmd.Stderr = nil
	out := &roleOutput{limit: monitor.MaxReplyBytes, operation: i.Operation, notify: notify, checkpoint: i.CheckpointNotice}
	cmd.Stdout = out
	if err := cmd.Start(); err != nil {
		_ = m.receipt(r, "done")
		return nil, ErrRole
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stop := func() error {
		cleanup, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		return stopOwned(cleanup, systemctl, r.Unit+".service", r.Marker, false)
	}
	err, cleanupErr := waitRole(ctx, done, cancel, stop)
	if cleanupErr != nil {
		return nil, errors.Join(ErrRole, ErrCleanup)
	}
	data := out.snapshot()
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if stopOwned(cleanup, systemctl, r.Unit+".service", r.Marker, knownACK(i.Operation, data)) != nil {
			return data, errors.Join(ErrRole, ErrCleanup)
		}
	}
	if m.receipt(r, "done") != nil {
		return data, ErrCleanup
	}
	if err != nil {
		return data, ErrRole
	}
	return data, nil
}

func waitRole(ctx context.Context, done <-chan error, cancel context.CancelFunc, stop func() error) (error, error) {
	select {
	case err := <-done:
		return err, nil
	case <-ctx.Done():
	}
	cleanup := stop()
	if cleanup != nil {
		cancel()
	}
	select {
	case err := <-done:
		return err, cleanup
	case <-time.After(5 * time.Second):
		cancel()
	}
	select {
	case err := <-done:
		return err, errors.Join(cleanup, ErrCleanup)
	case <-time.After(5 * time.Second):
		return ctx.Err(), ErrCleanup
	}
}

type roleOutput struct {
	final        bytes.Buffer
	pending      []byte
	limit, total int
	operation    monitor.Operation
	notify       func(monitor.Reply)
	ready        bool
	checkpoint   func(CheckpointNotice)
}

func (w *roleOutput) Write(p []byte) (int, error) {
	if len(p) > w.limit-w.total {
		return 0, ErrRole
	}
	w.total += len(p)
	if w.operation != monitor.StartCapture {
		return w.final.Write(p)
	}
	w.pending = append(w.pending, p...)
	for {
		end := bytes.IndexByte(w.pending, '\n')
		if end < 0 {
			break
		}
		line := w.pending[:end]
		if !w.ready && captureReady(line) {
			w.ready = true
			if w.notify != nil {
				w.notify(monitor.Reply{State: "READY"})
			}
		} else if notice, ok := decodeCheckpointNotice(line); ok {
			if w.checkpoint != nil {
				w.checkpoint(notice)
			}
		} else {
			_, _ = w.final.Write(line)
			_ = w.final.WriteByte('\n')
		}
		w.pending = w.pending[end+1:]
	}
	return len(p), nil
}

func (w *roleOutput) snapshot() []byte {
	return append(bytes.Clone(w.final.Bytes()), w.pending...)
}

func captureReady(line []byte) bool {
	var r struct {
		Capture  string `json:"capture"`
		Coverage string `json:"coverage"`
		Loss     string `json:"event_loss"`
	}
	return jsoninput.Decode(line, &r, true) == nil && r.Capture == "INPUT_STREAMS_READY" && r.Coverage == "UNKNOWN" && r.Loss == "UNKNOWN"
}

func knownACK(op monitor.Operation, data []byte) bool {
	switch op {
	case monitor.StartCapture, monitor.Assess:
		var ref artifact.ObjectReference
		return jsoninput.Decode(data, &ref, true) == nil && ref.Validate() == nil
	case monitor.EvaluateCheckpoint:
		var ack CheckpointACK
		return jsoninput.Decode(data, &ack, true) == nil && ack.Reference.Validate() == nil
	case monitor.Finalize:
		var refs ingest.Finalization
		return jsoninput.Decode(data, &refs, true) == nil && refs.Manifest.Validate() == nil && refs.Index.Validate() == nil
	case monitor.ProcessCapture:
		var result BatchACK
		return jsoninput.Decode(data, &result, true) == nil && len(result.Results) > 0
	case monitor.Discover, monitor.FetchJob, monitor.AuthCheck:
		var result FetchACK
		return jsoninput.Decode(data, &result, true) == nil && (result.Page != nil || result.Refs != nil || result.Code != "" || result.ArtifactAccess != "")
	default:
		return false
	}
}
