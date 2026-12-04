package monitor

import (
	"context"
	"errors"
	"slices"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

const ControlVersion = "launcher/v1"
const MaxRequestBytes = 256 << 10
const MaxReplyBytes = 1 << 20

type Operation string

const (
	OpenSession        Operation = "open_session"
	Discover           Operation = "discover"
	StartCapture       Operation = "start_capture"
	FetchJob           Operation = "fetch_job"
	ProcessCapture     Operation = "process_capture"
	EvaluateCheckpoint Operation = "evaluate_checkpoint"
	ProcessArtifacts   Operation = "process_artifacts"
	Finalize           Operation = "finalize"
	Assess             Operation = "assess"
	Cancel             Operation = "cancel"
	FinishSession      Operation = "finish_session"
	AuthCheck          Operation = "auth_check"
)

var ErrRequest = errors.New("invalid restricted operation request")
var ErrControl = errors.New("restricted control connection failed")

// Request carries registered handles, not execution properties or arbitrary refs.
type Request struct {
	Version      string          `json:"version"`
	ID           string          `json:"id"`
	Operation    Operation       `json:"operation"`
	Session      string          `json:"session,omitempty"`
	Job          string          `json:"job,omitempty"`
	Page         int             `json:"page,omitempty"`
	Target       string          `json:"target,omitempty"`
	ConfigDigest artifact.Digest `json:"config_digest,omitzero"`
	PolicyDigest artifact.Digest `json:"policy_digest,omitzero"`
	Candidate    string          `json:"candidate,omitempty"`
}

func (q Request) Validate() error {
	for _, id := range []string{q.ID, q.Session, q.Job, q.Target, q.Candidate} {
		if len(id) > 80 {
			return ErrRequest
		}
	}
	if q.Version != ControlVersion || artifact.ValidateID(q.ID) != nil {
		return ErrRequest
	}
	if q.Operation == OpenSession {
		return q.validateOpen()
	}
	if q.ConfigDigest != (artifact.Digest{}) || q.PolicyDigest != (artifact.Digest{}) {
		return ErrRequest
	}
	if q.Operation == AuthCheck {
		if q.Session != "" || q.Job != "" || q.Page != 0 || q.Target != "" || q.Candidate != "" && artifact.ValidateID(q.Candidate) != nil {
			return ErrRequest
		}
		return nil
	}
	return q.validateSessionOperation()
}

func (q Request) validateOpen() error {
	if q.ConfigDigest.Validate() != nil || q.PolicyDigest.Validate() != nil || q.Session != "" || q.Job != "" || q.Page != 0 || q.Target != "" || q.Candidate != "" {
		return ErrRequest
	}
	return nil
}

func (q Request) validateSessionOperation() error {
	if artifact.ValidateID(q.Session) != nil || q.Candidate != "" {
		return ErrRequest
	}
	if slices.Contains([]Operation{FetchJob, ProcessArtifacts, Finalize, Assess}, q.Operation) {
		if artifact.ValidateID(q.Job) != nil || q.Page != 0 || q.Target != "" {
			return ErrRequest
		}
		return nil
	}
	return q.validateSessionControl()
}

func (q Request) validateSessionControl() error {
	if q.Job != "" {
		return ErrRequest
	}
	if q.Operation == Discover {
		if q.Page <= 0 || q.Page > 1000 || q.Job != "" || q.Target != "" {
			return ErrRequest
		}
		return nil
	}
	if q.Operation == Cancel {
		if artifact.ValidateID(q.Target) != nil || q.Job != "" || q.Page != 0 {
			return ErrRequest
		}
		return nil
	}
	if q.Target != "" || q.Page != 0 {
		return ErrRequest
	}
	if !slices.Contains([]Operation{StartCapture, ProcessCapture, EvaluateCheckpoint, FinishSession}, q.Operation) || q.Job != "" {
		return ErrRequest
	}
	return nil
}

type RegisteredJob struct {
	Handle   string                `json:"handle"`
	Metadata acquire.DiscoveredJob `json:"metadata"`
	Binding  string                `json:"binding"`
}

// Reply is a bounded projection. Raw role stdout/stderr is never a control reply.
type Reply struct {
	Version        string                    `json:"version"`
	ID             string                    `json:"id"`
	Session        string                    `json:"session,omitempty"`
	State          string                    `json:"state"`
	Code           string                    `json:"code,omitempty"`
	Jobs           []RegisteredJob           `json:"jobs,omitempty"`
	NextPage       int                       `json:"next_page,omitempty"`
	Reference      *artifact.ObjectReference `json:"reference,omitempty"`
	ReportChannel  string                    `json:"report_channel,omitempty"`
	SummaryChannel string                    `json:"summary_channel,omitempty"`
	ArtifactAccess string                    `json:"artifact_access,omitempty"`
	RetrySeconds   int                       `json:"retry_after_seconds,omitempty"`
	Checkpoints    *collect.CheckpointStats  `json:"checkpoints,omitempty"`
}

// Control is consumed by the nonroot engine. Execute may run concurrently;
// cancellation must not wait for a long-running operation to finish first.
// A context deadline bounds the entire operation, including any terminal-ACK
// wait. An unconfirmed cleanup must not be reported as successful completion.
type Control interface {
	Execute(context.Context, Request, func(Reply)) (Reply, error)
	Close() error
}
