package monitor

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

func TestSummaryDecoderAndExistingCompletionSemantics(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ref := &artifact.ObjectReference{ID: "assessment-job", Digest: acquire.Hash(nil)}
	s := Summary{Version: "session-report/v1", SessionID: "session", ConfigDigest: acquire.Hash(nil), PolicyDigest: acquire.Hash(nil), StartedAt: at, FinishedAt: at.Add(time.Minute), Jobs: []JobSummary{{Handle: "job", JobID: "12", Binding: "MATCHED", State: "ASSESSED", Status: verify.Violation, Report: ref}}}
	raw, _ := json.Marshal(s)
	decoded, err := DecodeSummary(raw)
	if err != nil || !decoded.Complete() {
		t.Fatalf("nullable violation summary: %v", err)
	}
	for _, mutate := range []func(*Summary){
		func(s *Summary) { s.Jobs = nil },
		func(s *Summary) { s.Jobs[0].Codes = []string{"RUNNER_BINDING_RESOLVED"} },
		func(s *Summary) { s.DiscoveryIncomplete = true },
		func(s *Summary) { s.Provisional.Failed = 1 },
	} {
		var value Summary
		_ = json.Unmarshal(raw, &value)
		mutate(&value)
		b, _ := json.Marshal(value)
		got, err := DecodeSummary(b)
		if err != nil || got.Complete() {
			t.Fatalf("incomplete semantics changed: %v", err)
		}
	}
	for _, bad := range []string{
		string(raw) + `{}`,
		strings.Replace(string(raw), `"version":`, `"extra":true,"version":`, 1),
		strings.Replace(string(raw), `"job_id":"12"`, `"job_id":"12","job_id":"13"`, 1),
		strings.Replace(string(raw), `"binding":"MATCHED"`, `"Binding":"MATCHED"`, 1),
		strings.Replace(string(raw), `"state":"ASSESSED"`, `"state":"UNKNOWN"`, 1),
	} {
		if _, err := DecodeSummary([]byte(bad)); err == nil {
			t.Fatal("accepted malformed summary")
		}
	}
	// A retained ref on an incomplete row is legitimate; it is not a final result.
	s.Jobs[0].State, s.Jobs[0].Status = "INCOMPLETE", ""
	raw, _ = json.Marshal(s)
	if decoded, err := DecodeSummary(raw); err != nil || decoded.Complete() {
		t.Fatal("invalid partial-reference semantics", err)
	}
}

func TestCR02SummaryClockReversalOnlyRelaxesOrdering(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := Summary{Version: "session-report/v1", SessionID: "session", ConfigDigest: acquire.Hash(nil), PolicyDigest: acquire.Hash(nil), StartedAt: at, FinishedAt: at.Add(-time.Minute)}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeSummary(raw)
	if err != nil || !decoded.FinishedAt.Equal(s.FinishedAt) || !decoded.StartedAt.Equal(s.StartedAt) {
		t.Error("read boundary rejects valid clock reversal", err)
	}
	for _, invalid := range []string{
		strings.Replace(string(raw), `"started_at":"2026-01-01T00:00:00Z"`, `"started_at":"0001-01-01T00:00:00Z"`, 1),
		strings.Replace(string(raw), `"finished_at":"2025-12-31T23:59:00Z"`, `"finished_at":"0001-01-01T00:00:00Z"`, 1),
		strings.Replace(string(raw), `"session_id":"session"`, `"session_id":".."`, 1),
		strings.Replace(string(raw), `"version":`, `"extra":true,"version":`, 1),
	} {
		if invalid == string(raw) {
			t.Fatal("invalid timestamp/header fixture mutation missed its target")
		}
		if _, err := DecodeSummary([]byte(invalid)); err == nil {
			t.Error("ordering exception weakened individual timestamp/identity/schema checks")
		}
	}
}
