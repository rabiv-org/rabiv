package launcher

import (
	"strconv"

	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
)

// CheckpointNotice is emitted only by the Capture role. It registers immutable
// bytes with the helper; the controller cannot supply or substitute this ref.
type CheckpointNotice struct {
	State      string                      `json:"checkpoint"`
	Sequence   int                         `json:"sequence,omitempty"`
	Reference  *artifact.ObjectReference   `json:"reference,omitempty"`
	Window     *evidence.ObservationWindow `json:"window,omitempty"`
	Events     int                         `json:"events,omitempty"`
	Containers int                         `json:"containers,omitempty"`
	Stats      *collect.CheckpointStats    `json:"stats,omitempty"`
}

type CheckpointCollectInput struct {
	InputHeader
	Request         verify.RuntimeCheckpointRequest `json:"request"`
	CaptureSequence int                             `json:"capture_sequence"`
	CaptureChannel  string                          `json:"capture_channel"`
	MetadataChannel string                          `json:"metadata_channel"`
	OutputChannel   string                          `json:"output_channel"`
}

type CheckpointAssessInput struct {
	InputHeader
	Request        verify.RuntimeCheckpointRequest `json:"request"`
	PolicyPath     string                          `json:"policy_path"`
	RuntimeChannel string                          `json:"runtime_channel"`
	StaticChannel  string                          `json:"static_channel"`
	ReportChannel  string                          `json:"report_channel"`
}

type CheckpointACK struct {
	Reference artifact.ObjectReference `json:"reference"`
	Alerts    []verify.RuntimeAlert    `json:"alerts,omitempty"`
	Prefix    *verify.RuntimePrefix    `json:"prefix,omitempty"`
}

func checkpointObjectID(session string, sequence int) string {
	// Sequence is bounded by MaxCheckpoints; no untrusted name reaches storage.
	return "checkpoint-" + session + "-" + strconv.Itoa(sequence)
}

func evaluationObjectID(session string, sequence int) string {
	return "evaluation-" + session + "-" + strconv.Itoa(sequence)
}
