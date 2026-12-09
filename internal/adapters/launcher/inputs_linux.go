package launcher

import (
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/platform/adminfile"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

// InputHeader is written only by the trusted helper, not accepted from control
// requests. Paths locate pinned administrator-owned metadata, never object data.
type InputHeader struct {
	Version      string          `json:"version"`
	SessionID    string          `json:"session_id"`
	ConfigPath   string          `json:"config_path"`
	ConfigDigest artifact.Digest `json:"config_digest"`
}

func ReadRoleInput(args []string, out any) error {
	if len(args) != 2 || args[0] != "--request" {
		return monitor.ErrRequest
	}
	f, err := adminfile.Open(args[1])
	if err != nil {
		return monitor.ErrRequest
	}
	defer func() { _ = f.Close() }()
	// A batch can carry 1 MiB of target contexts plus bounded IDs/references.
	// This is private role metadata, not a larger public config or evidence cap.
	b, err := acquire.ReadLimit(f, 2<<20)
	if err != nil || jsoninput.Decode(b, out, true) != nil {
		return monitor.ErrRequest
	}
	return nil
}

type CaptureInput struct {
	InputHeader
	HostPIDNamespace correlate.HostPIDNamespace `json:"host_pid_namespace,omitzero"`
	ID               string                     `json:"id"`
	OutputChannel    string                     `json:"output_channel"`
	DockerSocket     string                     `json:"docker_socket"`
	TetraBinary      string                     `json:"tetra_binary"`
	TetragonAddress  string                     `json:"tetragon_address"`
	BootID           string                     `json:"boot_id"`
}

type MetadataTarget struct {
	Reference  artifact.ObjectReference `json:"reference"`
	Build      build.Identity           `json:"build"`
	WorkflowID string                   `json:"workflow_id"`
	ManifestID string                   `json:"manifest_id"`
}

type CollectInput struct {
	InputHeader
	BootID          string                   `json:"boot_id"`
	ID              string                   `json:"id"`
	CaptureChannel  string                   `json:"capture_channel"`
	MetadataChannel string                   `json:"metadata_channel"`
	OutputChannel   string                   `json:"output_channel"`
	CaptureRef      artifact.ObjectReference `json:"capture_ref"`
	Targets         []MetadataTarget         `json:"targets"`
}

type BatchACK struct {
	Results []collect.ProducedEvidence `json:"results"`
}

type FetchInput struct {
	InputHeader
	Operation        monitor.Operation      `json:"operation"`
	ID               string                 `json:"id"`
	Page             int                    `json:"page,omitempty"`
	Job              *acquire.DiscoveredJob `json:"job,omitempty"`
	CollectorChannel string                 `json:"collector_channel"`
	WorkerChannel    string                 `json:"worker_channel"`
	FinalizerChannel string                 `json:"finalizer_channel"`
}

type FetchACK struct {
	State          string                 `json:"state,omitempty"`
	Page           *acquire.DiscoveryPage `json:"page,omitempty"`
	Job            *acquire.DiscoveredJob `json:"job,omitempty"`
	Refs           *ingest.FetchRefs      `json:"refs,omitempty"`
	Code           string                 `json:"code,omitempty"`
	ArtifactAccess string                 `json:"artifact_access,omitempty"`
	RetrySeconds   int                    `json:"retry_after_seconds,omitempty"`
}

type FinalizationInput struct {
	InputHeader
	Job           acquire.DiscoveredJob     `json:"job"`
	ID            string                    `json:"id"`
	WorkflowID    string                    `json:"workflow_id"`
	GroupID       string                    `json:"group_id"`
	FetchChannel  string                    `json:"fetch_channel"`
	WorkerChannel string                    `json:"worker_channel"`
	OutputChannel string                    `json:"output_channel"`
	JobRef        artifact.ObjectReference  `json:"job_ref"`
	WorkerRef     *artifact.ObjectReference `json:"worker_ref,omitempty"`
	Selection     ingest.Selection          `json:"selection"`
}

func (h InputHeader) Config() (monitor.Config, error) {
	if h.Version != "role/v1" || artifact.ValidateID(h.SessionID) != nil || h.ConfigDigest.Validate() != nil {
		return monitor.Config{}, monitor.ErrRequest
	}
	b, err := adminfile.Read(h.ConfigPath, monitor.MaxConfigBytes)
	if err != nil || acquire.Hash(b) != h.ConfigDigest {
		return monitor.Config{}, monitor.ErrRequest
	}
	return monitor.DecodeConfig(b)
}

type AssessmentInput struct {
	InputHeader
	Job            acquire.DiscoveredJob `json:"job"`
	Request        verify.Request        `json:"request"`
	PolicyPath     string                `json:"policy_path"`
	PolicyDigest   artifact.Digest       `json:"policy_digest"`
	RuntimeChannel string                `json:"runtime_channel"`
	StaticChannel  string                `json:"static_channel"`
	ReportChannel  string                `json:"report_channel"`
	OperationCodes []string              `json:"operation_codes"`
}
