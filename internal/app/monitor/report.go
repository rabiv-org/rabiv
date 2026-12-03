package monitor

import (
	"bufio"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

const MaxReportBytes = 2 << 20

// JobReport retains the unchanged core assessment alongside acquisition failures
// and the CI lifecycle claims. Its status is observe-only, never release authority.
type JobReport struct {
	Version        string                `json:"version"`
	ConfigDigest   artifact.Digest       `json:"config_digest"`
	Job            acquire.DiscoveredJob `json:"job"`
	Assessment     verify.Assessment     `json:"assessment"`
	Status         verify.Status         `json:"status"`
	OperationCodes []string              `json:"operation_codes"`
}

func NewJobReport(hash artifact.Digest, j acquire.DiscoveredJob, a verify.Assessment, codes []string) (JobReport, error) {
	r := JobReport{Version: "job-report/v1", ConfigDigest: hash, Job: j, Assessment: a, Status: a.Status, OperationCodes: append([]string{}, codes...)}
	var budget correlate.TargetBudget
	if hash.Validate() != nil || j.Validate() != nil || budget.Add(j.Build) != nil || !j.Build.Consistent(a.Build) || len(codes) > 16 {
		return r, ErrRequest
	}
	if a.SchemaVersion != "assessment/v1" || artifact.ValidateID(a.SessionID) != nil || artifact.ValidateID(a.WorkflowID) != nil || artifact.ValidateID(a.AssessmentID) != nil || !validStatus(a.Status) {
		return r, ErrRequest
	}
	if validateReconciliations(a.Reconciliations) != nil {
		return r, ErrRequest
	}
	status, err := operationalStatus(a.Status, codes)
	if err != nil {
		return r, err
	}
	r.Status = status
	return r, nil
}

func operationalStatus(status verify.Status, codes []string) (verify.Status, error) {
	for _, code := range codes {
		switch code {
		case "RUNNER_BINDING_RESOLVED":
		case "UNRESOLVED_RUNNER", "JOB_NOT_TERMINAL":
			if status == verify.NoViolationObserved {
				status = verify.Inconclusive
			}
		case "FETCH_FAILED", "WORKER_FAILED", "FINALIZER_FAILED", "RUNTIME_FAILED", "RESOURCE_EXHAUSTED", "DISCOVERY_FAILED":
			if status != verify.Violation {
				status = verify.AssessmentError
			}
		default:
			return status, ErrRequest
		}
	}
	return status, nil
}

func validStatus(s verify.Status) bool {
	return s == verify.Violation || s == verify.AssessmentError || s == verify.Inconclusive || s == verify.NoViolationObserved
}

// DecodeReport keeps the core's existing nullable slices while closing all
// field names. jsoninput supplies Unicode/duplicate/trailing checks; v2 rejects
// unknown/case-alias fields without inventing a second token parser.
func DecodeReport(data []byte) (JobReport, error) {
	var r JobReport
	if len(data) > MaxReportBytes || jsoninput.Decode(data, &r, false) != nil || jsonv2.Unmarshal(data, &r, json.DefaultOptionsV1(), jsonv2.RejectUnknownMembers(true), jsonv2.MatchCaseInsensitiveNames(false)) != nil {
		return r, ErrRequest
	}
	want, err := NewJobReport(r.ConfigDigest, r.Job, r.Assessment, r.OperationCodes)
	if err != nil || r.Version != want.Version || r.Status != want.Status {
		return r, ErrRequest
	}
	return r, nil
}

// PutReport streams JSON directly into the existing bounded commit protocol.
// It neither buffers a second full report nor acknowledges a failed commit.
func PutReport(ctx context.Context, sink acquire.Sink, id string, r JobReport) (artifact.ObjectReference, error) {
	want, err := NewJobReport(r.ConfigDigest, r.Job, r.Assessment, r.OperationCodes)
	if artifact.ValidateID(id) != nil || err != nil || r.Version != want.Version || r.Status != want.Status {
		return artifact.ObjectReference{}, ErrRequest
	}
	reader, writer := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := bufio.NewWriter(writer)
		err := jsonv2.MarshalWrite(buffer, r, json.DefaultOptionsV1())
		if err == nil {
			err = buffer.Flush()
		}
		_ = writer.CloseWithError(err)
	}()
	ref, err := sink.Put(ctx, id, reader, MaxReportBytes)
	_ = reader.Close()
	<-done
	if err != nil {
		return artifact.ObjectReference{}, errors.Join(errors.New("report commit failed"), err)
	}
	return ref, nil
}

func validateReconciliations(outcomes []verify.AlertReconciliation) error {
	if len(outcomes) > verify.MaxCheckpointAlerts {
		return ErrRequest
	}
	seen := map[string]bool{}
	for _, outcome := range outcomes {
		if outcome.Validate() != nil || seen[outcome.AlertID] {
			return ErrRequest
		}
		seen[outcome.AlertID] = true
	}
	return nil
}
