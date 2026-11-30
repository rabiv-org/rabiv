package monitor

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
)

func TestDiscoveryProjectionFitsControlEnvelope(t *testing.T) {
	j, _ := reportFixture()
	encoded, _ := json.Marshal(j.Build)
	j.Build.Source.Ref = strings.Repeat("r", int(correlate.MaxContextBytes)-len(encoded)-len(`,"ref":""`))
	var budget correlate.TargetBudget
	if budget.Add(j.Build) != nil {
		t.Fatal("invalid boundary fixture")
	}
	j.Name = strings.Repeat("\x00", 1024)
	j.Status = strings.Repeat("\x00", 64)
	j.RunnerID = strings.Repeat("\x00", 128)
	j.RunnerSystemID = j.RunnerID
	r := Reply{Version: ControlVersion, ID: strings.Repeat("r", 80), Session: strings.Repeat("s", 80), State: "COMPLETED"}
	for range acquire.DiscoveryPageSize {
		r.Jobs = append(r.Jobs, RegisteredJob{Handle: strings.Repeat("h", 80), Metadata: j, Binding: "UNRESOLVED_RUNNER"})
	}
	b, err := json.Marshal(r)
	if err != nil || len(b) > MaxReplyBytes {
		t.Fatalf("projection exceeds control limit: %d %v", len(b), err)
	}
}

func TestSessionSummaryEncodingBound(t *testing.T) {
	id := build.Identity{Provider: build.GitLab, Instance: "https://g", ProjectID: "1", JobID: ""}
	b, _ := json.Marshal(id)
	id.JobID = strings.Repeat("1", int(correlate.MaxIdentityBytes)-len(b))
	r := artifact.ObjectReference{ID: strings.Repeat("x", 80), Digest: acquire.Hash(nil)}
	s := Summary{Version: "session-report/v1", SessionID: strings.Repeat("s", 80)}
	codes := make([]string, 16)
	for i := range codes {
		codes[i] = "CAPTURE_CLEANUP_UNCONFIRMED"
	}
	for range 1024 {
		s.Jobs = append(s.Jobs, JobSummary{Handle: strings.Repeat("h", 80), JobID: id.JobID, Binding: "UNRESOLVED_RUNNER", State: "INCOMPLETE", Status: verify.AssessmentError, Report: &r, Codes: codes})
	}
	for range 128 {
		s.Excluded = append(s.Excluded, ExcludedJob{Build: id, Reason: "RESOURCE_EXHAUSTED"})
	}
	for range MaxSessionCheckpoints {
		s.Provisional.Reports = append(s.Provisional.Reports, r)
	}
	for range 16 {
		s.Provisional.Codes = append(s.Provisional.Codes, "INVALID_CHECKPOINT_RESULT")
	}
	index := verify.MaxCheckpointRecords - 1
	for range verify.MaxCheckpointAlerts {
		s.Jobs[0].Reconciliations = append(s.Jobs[0].Reconciliations, verify.AlertReconciliation{AlertID: strings.Repeat("a", 128), State: "UNRESOLVED", CheckpointRef: r, FinalRuntimeRef: &r, EventIndex: &index, ScopeID: strings.Repeat("s", 128), Code: "CHECKPOINT_EVENT_PREFIX_MISMATCH"})
	}
	b, err := json.Marshal(s)
	if err != nil || len(b) > MaxReportBytes {
		t.Fatalf("summary exceeds stored/consumer envelope: %d %v", len(b), err)
	}
	if strings.Contains(string(b), "alert_reconciliations") {
		t.Fatal("summary duplicated outcomes already retained in referenced job reports")
	}
}
