package presentation

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

func snapshotFixture(at time.Time) Snapshot {
	a := NewAccumulator(128)
	a.Observe(monitor.Observation{SessionID: "session", Phase: "STARTING"})
	end := at.Add(180 * time.Second)
	a.Observe(monitor.Observation{SessionID: "session", Phase: "CAPTURING", NominalStart: &at, NominalEnd: &end, DurationSeconds: 180})
	s := a.Freeze()
	s.Identity = Identity{SessionID: "session", InvocationID: strings.Repeat("a", 32), BootID: "boot"}
	seq := uint64(1)
	s.Sequence = &seq
	s.UpdatedAt = &at
	return s
}

func TestSnapshotBoundsUseActualGoEncodingAndKeepFullIdentities(t *testing.T) {
	a := NewAccumulator(1024)
	a.Observe(monitor.Observation{SessionID: "session", Phase: "CAPTURING"})
	for i := 0; i < 1024; i++ {
		id := strings.Repeat("1", 990) + fmt.Sprint(i+1)
		a.Observe(monitor.Observation{SessionID: "session", Job: &monitor.ObservedJob{ID: id, Name: strings.Repeat("<", 1024), CIStatus: strings.Repeat("<", 64), Binding: "UNRESOLVED_RUNNER", State: "ADMITTED"}})
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < verify.MaxCheckpointAlerts; i++ {
		a.Observe(monitor.Observation{SessionID: "session", Alert: &monitor.ObservedAlert{ID: fmt.Sprintf("alert-%d", i), JobID: strings.Repeat("1", 990), RuleID: strings.Repeat("r", 128), RuleType: strings.Repeat("<", 64), Kind: strings.Repeat("<", 32), Value: strings.Repeat("<", 1024), At: at, Total: i + 1}})
	}
	codes := make([]string, 16)
	for i := range codes {
		codes[i] = strings.Repeat("c", 128)
	}
	a.Observe(monitor.Observation{SessionID: "session", Checkpoints: &monitor.ProvisionalSummary{Completed: 24, Requested: 32768, Skipped: 32768, Coalesced: 32768, Failed: 32768, Alerts: 256, Omitted: ^uint64(0), Codes: codes}})
	s := a.Freeze()
	s.Identity = Identity{SessionID: "session", InvocationID: strings.Repeat("a", 32), BootID: strings.Repeat("b", 128)}
	seq := uint64(1)
	s.Sequence = &seq
	s.UpdatedAt = &at
	if s.Jobs.Admitted != 1024 || s.Jobs.Omitted == 0 || len(s.Jobs.Rows)+s.Jobs.Omitted != 1024 || s.Alerts.Total != 256 || len(s.Alerts.Recent) != 5 || s.Alerts.DetailsOmitted != 251 {
		t.Fatalf("lost counters: %+v %+v", s.Jobs, s.Alerts)
	}
	for _, row := range s.Jobs.Rows {
		encoded, _ := json.Marshal(row)
		if len(encoded)+1 > rowBound(row) || len(row.ID) < 990 || !row.Truncated {
			t.Fatal("invalid encoded bound or identity truncation")
		}
	}
	raw, _ := json.Marshal(s)
	if len(raw) > MaxSnapshotBytes || len(raw) > MaxRowsBytes+MaxOtherBytes {
		t.Fatalf("snapshot exceeds derived ceiling: %d", len(raw))
	}
	s.Jobs.Rows = nil
	header, _ := json.Marshal(s)
	if len(header) > MaxOtherBytes {
		t.Fatalf("non-row bound: %d", len(header))
	}
	if _, err := DecodeSnapshot(raw); err != nil {
		t.Fatal("bounded snapshot cannot be consumed", err)
	}
	t.Logf("encoded snapshot=%d bytes; non-row fields=%d bytes; rows admitted=%d, displayed=%d", len(raw), len(header), s.Jobs.Admitted, s.Jobs.Admitted-s.Jobs.Omitted)
}

func TestSnapshotStrictDecodingAndRecoveryRepresentation(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := snapshotFixture(at)
	raw, _ := json.Marshal(s)
	for _, bad := range []string{string(raw) + `{}`, strings.Replace(string(raw), `"version":`, `"extra":true,"version":`, 1), strings.Replace(string(raw), `"phase":"CAPTURING"`, `"Phase":"CAPTURING"`, 1), strings.Replace(string(raw), `"sequence":1`, `"sequence":1,"sequence":2`, 1), strings.Replace(string(raw), `"admitted":0`, `"admitted":1`, 1), strings.Replace(string(raw), `"duration_seconds":180`, `"duration_seconds":181`, 1), strings.Repeat(" ", MaxSnapshotBytes+1)} {
		if _, err := DecodeSnapshot([]byte(bad)); err == nil {
			t.Fatal("accepted malformed snapshot")
		}
	}
	summary := monitor.Summary{SessionID: "session", Version: "session-report/v1", StartedAt: at, FinishedAt: at.Add(time.Minute), ConfigDigest: acquire.Hash(nil), PolicyDigest: acquire.Hash(nil)}
	recovered := Recovered(summary, s.Identity, nil)
	if recovered.Origin != "committed_summary" || recovered.Sequence != nil || recovered.UpdatedAt != nil || recovered.Terminal.OperationResult != nil || recovered.Terminal.SummaryRef != nil || recovered.Terminal.SummaryBinding != "protected_storage" || recovered.Validate() != nil {
		t.Fatal("recovery invented publication metadata")
	}
}

func TestProjectionCopiesBeforeCoalescingAndDoesNotPromoteUnassessedRows(t *testing.T) {
	a := NewAccumulator(128)
	ready := true
	a.Observe(monitor.Observation{SessionID: "session", Phase: "CAPTURING", Ready: &ready})
	a.Observe(monitor.Observation{SessionID: "session", Job: &monitor.ObservedJob{ID: "21", Name: "normal", CIStatus: "running", Binding: "MATCHED", State: "ADMITTED"}})
	first := a.Freeze()
	a.Observe(monitor.Observation{SessionID: "session", Job: &monitor.ObservedJob{ID: "21", Name: "normal", CIStatus: "success", Binding: "MATCHED", State: "ADMITTED"}})
	ref := artifact.ObjectReference{ID: "assessment-job", Digest: acquire.Hash(nil)}
	a.Observe(monitor.Observation{SessionID: "session", Job: &monitor.ObservedJob{ID: "21", Binding: "MATCHED", State: "INCOMPLETE", Report: &ref}})
	ref.ID = "mutated"
	if first.Jobs.Rows[0].CIStatus != "running" {
		t.Fatal("snapshot aliases mutable state")
	}
	last := a.Freeze()
	if last.Jobs.Rows[0].Report.ID != "assessment-job" || last.Jobs.Rows[0].State != "INCOMPLETE" || last.Jobs.Rows[0].Status != "" {
		t.Fatal("reference mutation or unassessed promotion")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 100 {
				_ = a.Freeze()
			}
		})
	}
	for range 100 {
		a.Observe(monitor.Observation{SessionID: "session", DiscoveryIncomplete: &ready})
	}
	wg.Wait()
}

func TestSafeTextHandlesControlSequencesBidiAndUTF8Bounds(t *testing.T) {
	got, cut := SafeText("ok\x1b[31mRED\x1b[0m\x1b]52;c;secret\a\u202espoof\nnext", 256)
	if cut || strings.ContainsAny(got, "\x1b\a\u202e\n") || strings.Contains(got, "secret") || !strings.Contains(got, "okREDspoof next") {
		t.Fatalf("unsafe text: %q", got)
	}
	got, cut = SafeText(strings.Repeat("界", 1000), 64)
	if !cut || len(got) > 64 || strings.ContainsRune(got, '\ufffd') {
		t.Fatal("invalid UTF-8 boundary")
	}
}

func BenchmarkProjectionAndFreeze(b *testing.B) {
	for _, count := range []int{128, 1024} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			a := NewAccumulator(count)
			for i := 0; i < count; i++ {
				a.Observe(monitor.Observation{SessionID: "session", Job: &monitor.ObservedJob{ID: fmt.Sprint(i + 1), Name: "normal", CIStatus: "running", Binding: "MATCHED", State: "ADMITTED"}})
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				a.Observe(monitor.Observation{SessionID: "session", Job: &monitor.ObservedJob{ID: "1", Name: "normal", CIStatus: "running", Binding: "MATCHED", State: "ADMITTED"}})
				_ = a.Freeze()
			}
		})
	}
}
