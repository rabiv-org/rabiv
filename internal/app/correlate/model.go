// Package correlate resolves supplied runtime claims without inventing starts,
// coverage, producer authentication, or artifact causality.
package correlate

import (
	"errors"
	"time"

	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

// Container is an allowlisted Docker observation. StartedAt/FinishedAt come only
// from nonzero State timestamps. At is discovery/event time, never a substitute.
type Container struct {
	ID             string     `json:"id"`
	At             time.Time  `json:"at"`
	StartedAt      *time.Time `json:"started_at,omitempty"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
	JobID          string     `json:"job_id,omitempty"`
	ProjectID      string     `json:"project_id,omitempty"`
	PipelineID     string     `json:"pipeline_id,omitempty"`
	CommitSHA      string     `json:"commit_sha,omitempty"`
	RunnerSystemID string     `json:"runner_system_id,omitempty"`
	RawRole        string     `json:"raw_role,omitempty"`
	Action         string     `json:"action,omitempty"`
}

// EventKind describes supported observations, not completed file/network effects.
type EventKind string

const (
	ProcessExec     EventKind = "PROCESS_EXEC"
	ProcessExit     EventKind = "PROCESS_EXIT"
	FileWriteIntent EventKind = "FILE_WRITE_INTENT"
	TCPConnect      EventKind = "TCP_CONNECT"
	Unsupported     EventKind = "UNSUPPORTED"
	SourceLoss      EventKind = "SOURCE_LOSS"
	MaxExecIDBytes            = 1024
)

// Event excludes process arguments, environment, credentials and payload bytes.
// ExecID is the source's process identity; PID alone is never a correlation key.
type Event struct {
	Kind               EventKind    `json:"kind"`
	NativeKind         string       `json:"native_kind,omitempty"`
	LossCount          *uint64      `json:"loss_count,omitempty"`
	At                 time.Time    `json:"at"`
	Source             string       `json:"source"`
	ContainerID        string       `json:"container_id,omitempty"`
	ExecID             string       `json:"exec_id,omitempty"`
	ParentExecID       string       `json:"parent_exec_id,omitempty"`
	PID                uint32       `json:"pid,omitempty"`
	PIDNamespace       PIDNamespace `json:"pid_namespace,omitzero"`
	Binary             string       `json:"binary,omitempty"`
	FilePath           string       `json:"file_path,omitempty"`
	WriteMask          uint32       `json:"write_mask,omitempty"`
	DestinationAddress string       `json:"destination_address,omitempty"`
	DestinationPort    uint16       `json:"destination_port,omitempty"`
}

// Diagnostic is a closed machine-readable observation count, not arbitrary logs.
type Diagnostic struct {
	Code  string `json:"code"`
	Count uint64 `json:"count"`
}

// Capture is an immutable, bounded acquisition snapshot. Interrupted captures can
// contain useful bytes; the window never asserts continuous/complete observation.
type Capture struct {
	Version          string                     `json:"version"`
	CaptureID        string                     `json:"capture_id"`
	HostID           string                     `json:"host_id"`
	BootID           string                     `json:"boot_id"`
	HostPIDNamespace uint32                     `json:"host_pid_namespace,omitempty"`
	Window           evidence.ObservationWindow `json:"window"`
	Containers       []Container                `json:"containers"`
	Events           []Event                    `json:"events"`
	Gaps             []evidence.Gap             `json:"gaps"`
	Diagnostics      []Diagnostic               `json:"diagnostics"`
	Interrupted      bool                       `json:"interrupted"`
	Dropped          uint64                     `json:"dropped"`
}

// Validate checks metadata, never resource admission, coverage or identity trust.
func (c Capture) Validate() error {
	if c.Version != "runtime-capture/v1" || artifact.ValidateID(c.CaptureID) != nil || artifact.ValidateID(c.HostID) != nil || artifact.ValidateID(c.BootID) != nil || c.Window.Validate() != nil || c.Containers == nil || c.Events == nil || c.Gaps == nil || c.Diagnostics == nil {
		return errors.New("invalid runtime capture")
	}
	for _, v := range c.Containers {
		if err := v.validate(); err != nil {
			return err
		}
	}
	for _, v := range c.Events {
		if err := v.Validate(); err != nil {
			return err
		}
	}
	for _, g := range c.Gaps {
		if g.Validate() != nil {
			return errors.New("invalid observation gap")
		}
	}
	return nil
}

// DecodeCapture validates one size-bounded internal snapshot.
func DecodeCapture(data []byte, limit int64) (Capture, error) {
	var c Capture
	if limit <= 0 || limit > MaxCaptureBytes || int64(len(data)) > limit || jsoninput.Decode(data, &c, true) != nil {
		return c, errors.New("invalid capture JSON")
	}
	if err := c.Validate(); err != nil {
		return c, err
	}
	return c, checkCaptureEnvelope(c, limit)
}

// DecodeAndResolve avoids repeating encoded-byte admission for a snapshot that
// DecodeCapture has just checked. Direct Resolve calls still enforce admission.
func DecodeAndResolve(data []byte, limit int64, targets []build.Context) (Capture, Result, error) {
	c, err := DecodeCapture(data, limit)
	if err != nil {
		return c, Result{}, err
	}
	r, err := resolve(c, targets, "")
	return c, r, err
}

// DecodeAndResolveOnRunner adds the configured runner-manager consistency check
// for automated sessions. All IDs/epochs remain in the ambiguity index, including
// ones with missing or different runner claims. Matching is not authentication.
func DecodeAndResolveOnRunner(data []byte, limit int64, targets []build.Context, runner string) (Capture, Result, error) {
	return DecodeAndResolveBoundedOnRunner(data, limit, targets, runner, MaxCaptureRecords, MaxDiagnosticRecords)
}

// DecodeAndResolveBoundedOnRunner admits a smaller processing profile before
// correlation without rechecking or rescanning the decoded capture envelope.
func DecodeAndResolveBoundedOnRunner(data []byte, limit int64, targets []build.Context, runner string, maxRecords, maxDiagnostics int) (Capture, Result, error) {
	if artifact.ValidateID(runner) != nil || maxRecords <= 0 || maxRecords > MaxCaptureRecords || maxDiagnostics <= 0 || maxDiagnostics > MaxDiagnosticRecords {
		return Capture{}, Result{}, errors.New("invalid expected runner manager")
	}
	c, err := DecodeCapture(data, limit)
	if err != nil {
		return c, Result{}, err
	}
	if len(c.Events) > maxRecords-len(c.Containers) || len(c.Diagnostics) > maxDiagnostics {
		return c, Result{}, ErrEnvelope
	}
	r, err := resolve(c, targets, runner)
	return c, r, err
}

func (v Container) validate() error {
	if (build.ContainerIdentity{Runtime: "DOCKER", CanonicalID: v.ID}).Validate() != nil || build.ValidateTime(v.At) != nil {
		return errors.New("invalid container observation")
	}
	if v.StartedAt != nil && build.ValidateTime(*v.StartedAt) != nil || v.FinishedAt != nil && build.ValidateTime(*v.FinishedAt) != nil || v.StartedAt != nil && v.FinishedAt != nil && v.FinishedAt.Before(*v.StartedAt) {
		return errors.New("invalid runtime state timestamps")
	}
	return nil
}

// Validate checks normalized event syntax, not its attribution or authenticity.
func (v Event) Validate() error {
	if build.ValidateTime(v.At) != nil || v.Source == "" || len(v.ExecID) > MaxExecIDBytes || len(v.ParentExecID) > MaxExecIDBytes {
		return errors.New("invalid runtime event")
	}
	if v.ContainerID != "" && (build.ObservedContainerID{Runtime: "DOCKER", Value: v.ContainerID}).Validate() != nil {
		return errors.New("invalid observed container ID")
	}
	switch v.Kind {
	case ProcessExec, ProcessExit, FileWriteIntent, TCPConnect, Unsupported, SourceLoss:
	default:
		return errors.New("unsupported normalized event kind")
	}
	if v.Kind == SourceLoss && v.LossCount == nil || v.Kind != SourceLoss && v.LossCount != nil {
		return errors.New("invalid source loss report")
	}
	return nil
}
