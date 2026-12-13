package terminal

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

func finalReference() *artifact.ObjectReference {
	return &artifact.ObjectReference{ID: "report-101", Digest: artifact.Digest{Algorithm: "sha256", Value: strings.Repeat("a", 64)}}
}

func TestP01CaptureTableAndContinuousProgress(t *testing.T) {
	s := liveFixture()
	s.Jobs.Admitted = 2
	s.Jobs.Rows = append(s.Jobs.Rows, presentation.Job{ID: "102", Name: "编译", CIStatus: "running", Binding: "MATCHED", State: "ADMITTED"})
	view := (Renderer{Width: 80}).Live(s, 90*time.Second, "spin")
	for _, want := range []string{"Estimated time remaining\n00:01:30\n", strings.Repeat("━", 30) + strings.Repeat("─", 30), "JOB ID", "NAME", "CI STATUS"} {
		if !strings.Contains(view, want) {
			t.Errorf("missing %q in %q", want, view)
		}
	}
	var columns []int
	headerColumn := -1
	for _, line := range strings.Split(view, "\n") {
		if i := strings.Index(line, "CI STATUS"); i >= 0 {
			headerColumn = ansi.StringWidth(line[:i])
		}
		if i := strings.Index(line, "Running"); i >= 0 {
			columns = append(columns, ansi.StringWidth(line[:i]))
		}
	}
	if len(columns) != 2 || columns[0] != columns[1] || columns[0] != headerColumn {
		t.Fatalf("CI statuses not aligned by display width: %v\n%s", columns, view)
	}
}

func TestP01NarrowLivePreservesBoundsAndSanitization(t *testing.T) {
	s := liveFixture()
	s.Jobs.Rows = nil
	s.Jobs.Admitted, s.Jobs.Omitted = 21, 1
	for range 20 {
		s.Jobs.Rows = append(s.Jobs.Rows, presentation.Job{ID: "18517103464", Name: strings.Repeat("编译", 20) + "\x1b]52;c;secret\a", CIStatus: "running", Binding: "MATCHED"})
	}
	view := (Renderer{Width: 32, Height: 20}).Live(s, time.Minute, "")
	prose := strings.Join(strings.Fields(view), " ")
	for _, want := range []string{"18517103464", "CI: Running", "more display rows", "job rows omitted from live", "shortened for display"} {
		if !strings.Contains(prose, want) {
			t.Error("lost narrow-view detail", want, view)
		}
	}
	if strings.ContainsAny(view, "\x1b\a") || strings.Contains(view, "secret") || strings.Count(view, "CI: Running") >= 20 {
		t.Fatal("unsafe or unbounded narrow rows", view)
	}
	for _, line := range strings.Split(view, "\n") {
		if ansi.StringWidth(line) > 32 {
			t.Fatal("narrow line overflows", line)
		}
	}
}

func TestP01ProcessingHierarchyAndAcknowledgement(t *testing.T) {
	s := liveFixture()
	for _, phase := range []string{"DRAINING", "ACQUIRING", "PROCESSING_RUNTIME", "PROCESSING_STATIC", "ASSESSING", "FINALIZING"} {
		s.Phase, s.Capture.Outcome = phase, "SUCCEEDED"
		view := (Renderer{Width: 80}).Live(s, 0, "spin")
		if !strings.HasPrefix(view, "Capture completed\n\nspin ") || strings.Contains(view, "Estimated time remaining") || strings.Contains(view, "00:00:00") {
			t.Errorf("phase hierarchy or stale timer for %s: %s", phase, view)
		}
	}
	s.Phase, s.Capture.Outcome = "CAPTURING", "PENDING"
	view := (Renderer{Width: 80}).Live(s, 0, "spin")
	if !strings.Contains(view, "spin Waiting for capture completion") || strings.Contains(view, "Capture completed") {
		t.Fatalf("missing ACK wait indicator: %s", view)
	}
}

func TestP02DiscoveryIncompleteFixture(t *testing.T) {
	start := time.Date(2026, 12, 5, 6, 0, 0, 0, time.UTC)
	// Counts are owner-provided; IDs and the second verdict are synthetic.
	s := monitor.Summary{SessionID: "s-aaaaaaaaaaaaaaaaaaaaaaaaaa", StartedAt: start, FinishedAt: start.Add(3 * time.Minute), DiscoveryIncomplete: true, ExcludedObservations: 752, Excluded: make([]monitor.ExcludedJob, 52), Provisional: monitor.ProvisionalSummary{Enabled: true, Completed: 11, Skipped: 24}, Jobs: []monitor.JobSummary{{JobID: "101", State: "ASSESSED", Status: verify.Violation, Report: finalReference()}, {JobID: "102", State: "ASSESSED", Status: verify.NoViolationObserved}}}
	view := (Renderer{Width: 80}).Summary(s)
	for _, want := range []string{"Incomplete", "2 of 2 assessed", "1 violation", "JOB ID", "ASSESSMENT", "Additional CI jobs may not have been discovered.", "752 excluded observations · 52 retained entries", "Counts do not represent unique jobs.", "11 completed · 24 skipped · 0 failed", "0 provisional alerts", "--job 101"} {
		if !strings.Contains(view, want) {
			t.Errorf("missing %q: %s", want, view)
		}
	}
	for _, unwanted := range []string{"1 violations", "DISCOVERY_FAILED", "DISCOVERY_TIMEOUT", "Skipped work", "No provisional alerts reported.", "Results are limited to available evidence."} {
		if strings.Contains(view, unwanted) {
			t.Errorf("invented/redundant detail %q: %s", unwanted, view)
		}
	}
}

func TestP01InspectionGuidanceRequiresAssessedValidReference(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		ref         *artifact.ObjectReference
		want        bool
	}{
		{"assessed", "ASSESSED", finalReference(), true},
		{"unassessed", "INCOMPLETE", finalReference(), false},
		{"missing", "ASSESSED", nil, false},
		{"invalid", "ASSESSED", &artifact.ObjectReference{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := monitor.Summary{Jobs: []monitor.JobSummary{{JobID: "101", State: tc.state, Status: verify.NoViolationObserved, Report: tc.ref}}}
			view := (Renderer{}).Summary(s)
			if strings.Contains(view, "rabiv report show") != tc.want {
				t.Fatal("incorrect inspection guidance", view)
			}
		})
	}
	if view := (Renderer{}).Summary(monitor.Summary{}); strings.Contains(view, "rabiv report show") {
		t.Fatal("empty summary offers job inspection", view)
	}
}

func TestP01SummarySingularCountsAndRetainedDetails(t *testing.T) {
	start := time.Date(2026, 12, 5, 6, 0, 0, 0, time.UTC)
	s := monitor.Summary{SessionID: "s-aaaaaaaaaaaaaaaaaaaaaaaaaa", StartedAt: start, FinishedAt: start.Add(time.Minute), ExcludedObservations: 1, Excluded: []monitor.ExcludedJob{{Reason: "UNRESOLVED_RUNNER"}}, ExcludedTruncated: true, Jobs: []monitor.JobSummary{{JobID: "101", State: "ASSESSED", Status: verify.Violation}, {JobID: "102", State: "ASSESSED", Status: verify.NoViolationObserved}, {JobID: "103", State: "INCOMPLETE"}}}
	view := (Renderer{Width: 100, Height: 20}).Summary(s)
	for _, want := range []string{"1 violation", "+ 1 more job;", "1 excluded observation · 1 retained entry", "Excluded discovery details were truncated."} {
		if !strings.Contains(view, want) {
			t.Error("incorrect singular count or hidden retained detail", want, view)
		}
	}
	for _, unwanted := range []string{"1 violations", "1 more jobs", "1 excluded observations", "1 retained entries", "DISCOVERY_FAILED"} {
		if strings.Contains(view, unwanted) {
			t.Error("incorrect grammar or invented reason", unwanted, view)
		}
	}
}

func TestP01HistoryLayoutKeepsFullIDs(t *testing.T) {
	h := presentation.History{Sessions: []presentation.SessionBrief{{SessionID: "s-aaaaaaaaaaaaaaaaaaaaaaaaaa", StartedAt: time.Date(2026, 12, 5, 6, 0, 0, 0, time.UTC), Admitted: 2, Assessed: 2, Violations: 1}}}
	wide := (Renderer{Width: 80}).History(h)
	for _, want := range []string{"Sessions\n", "STARTED (UTC)", "ASSESSED", "VIOLATIONS", "RESULT", "Showing 1 session"} {
		if !strings.Contains(wide, want) {
			t.Error("missing history field", want, wide)
		}
	}
	for _, width := range []int{32, 80} {
		view := (Renderer{Width: width}).History(h)
		if !strings.Contains(view, "\ns-aaaaaaaaaaaaaaaaaaaaaaaaaa\n") || !strings.Contains(view, "Incomplete") || strings.Contains(view, "\x1b") {
			t.Fatal("lost ID, completion or no-color compatibility", view)
		}
	}
}

func TestP02LiveEarlyEvaluationStates(t *testing.T) {
	enabled, disabled := true, false
	for _, tc := range []struct {
		name string
		c    presentation.Checkpoints
		want string
		zero bool
	}{
		{"unknown", presentation.Checkpoints{}, "availability is not established", false},
		{"disabled", presentation.Checkpoints{Enabled: &disabled}, "Early evaluation disabled", false},
		{"waiting", presentation.Checkpoints{Enabled: &enabled}, "No completed early evaluation yet", false},
		{"available", presentation.Checkpoints{Enabled: &enabled, Completed: 1}, "No provisional alerts reported.", true},
		{"failed", presentation.Checkpoints{Enabled: &enabled, Completed: 1, Failed: 1, Codes: []string{"CHECKPOINT_FAILED"}}, "Checkpoint evaluation failed", false},
		{"publication failed", presentation.Checkpoints{Enabled: &enabled, Completed: 1, Capture: &collect.CheckpointStats{Failed: 1}}, "Capture checkpoint publication limited", false},
		{"publication exhausted", presentation.Checkpoints{Enabled: &enabled, Completed: 1, Capture: &collect.CheckpointStats{Exhausted: true}}, "Capture checkpoint publication limited", false},
		{"omitted", presentation.Checkpoints{Enabled: &enabled, Completed: 1, Omitted: 2}, "2 findings omitted", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := liveFixture()
			s.Checkpoints = tc.c
			view := (Renderer{Width: 80}).Live(s, time.Minute, "")
			if !strings.Contains(view, tc.want) || strings.Contains(view, "No provisional alerts reported.") != tc.zero {
				t.Fatal("incorrect early evaluation state", view)
			}
		})
	}
}

func TestP02SkippedReasonsAreNotFailures(t *testing.T) {
	s := liveFixture()
	enabled := true
	s.Checkpoints = presentation.Checkpoints{Enabled: &enabled, Completed: 11, Skipped: 24, Codes: []string{"UNCHANGED", "INSUFFICIENT_CHECKPOINT_DEADLINE", "FUTURE_SKIP_CODE"}}
	view := (Renderer{Width: 80}).Live(s, time.Minute, "")
	for _, want := range []string{"11 completed · 24 skipped · 0 failed", "Skipped work\n", "No new checkpoint or job metadata to evaluate.", "Insufficient time for safe evaluation and terminal acknowledgement.", "FUTURE_SKIP_CODE"} {
		if !strings.Contains(view, want) {
			t.Errorf("missing %q: %s", want, view)
		}
	}
	if strings.Contains(view, "reported failures") || strings.Contains(view, "evaluation failed") {
		t.Fatal("skips mislabeled as failures", view)
	}
}

func TestP02PositiveAlertsAndOmissionsSurviveEvaluationLimitations(t *testing.T) {
	enabled, disabled := true, false
	for _, state := range []*bool{nil, &enabled, &disabled} {
		s := liveFixture()
		s.Checkpoints = presentation.Checkpoints{Enabled: state, Failed: 1, Omitted: 2, Codes: []string{"CHECKPOINT_FAILED"}}
		s.Alerts = presentation.Alerts{Total: 3, DetailsOmitted: 2, Recent: []presentation.Alert{{ID: "alert-1", JobID: "21", RuleID: "deny-tools", RuleType: "process.deny", Kind: "PROCESS_EXEC", Value: "/usr/bin/nmap"}}}
		view := (Renderer{Width: 100}).Live(s, time.Minute, "")
		for _, want := range []string{"Early alerts · 3", "Provisional", "Job 21", "deny-tools", "/usr/bin/nmap", "2 earlier alert summaries not displayed", "2 findings omitted", "Checkpoint evaluation failed"} {
			if !strings.Contains(view, want) {
				t.Error("limitation hid accepted alert or omission", want, view)
			}
		}
		if strings.Contains(view, "No provisional alerts reported.") || strings.Contains(view, "0 provisional alerts") {
			t.Fatal("positive alert contradicted", view)
		}
	}
}

func TestP01ResolvedRunnerBindingIsInformation(t *testing.T) {
	view := (Renderer{}).Job(monitor.JobReport{Job: structJob(), Status: verify.NoViolationObserved, OperationCodes: []string{"RUNNER_BINDING_RESOLVED"}, Assessment: verify.Assessment{Status: verify.NoViolationObserved}})
	if !strings.Contains(view, "Runner binding resolved (RUNNER_BINDING_RESOLVED)") || strings.Contains(view, "Operational problems") {
		t.Fatal("resolved binding mislabeled as operational failure", view)
	}
}

func TestP01JobSectionsAndExactSuccessCodeOmissions(t *testing.T) {
	success := []string{"OBSERVATIONAL_CHECK_EVALUATED", "SUBJECT_DIGEST_MATCHES_CLAIM", "SUPPORTED_PROVENANCE_PRESENT", "SUPPORTED_PROFILE_COMPLETE", "SBOM_BINDING_VALIDATED"}
	reasons := append(append([]string{}, success...), "HOST_EXECUTION_OUT_OF_SCOPE", "FUTURE_SUCCESS_CODE", "UNRESOLVED_RUNTIME_CANDIDATE")
	a := verify.Assessment{Status: verify.Inconclusive, Runtime: verify.RuntimeSummary{Coverage: "UNKNOWN"}, Rules: []verify.RuleResult{{ID: "network", Type: policy.TCPAllow, Applicable: true, Status: verify.Inconclusive, Reasons: reasons, Findings: []verify.Finding{{Value: "finding"}}}, {ID: "static", Type: policy.ArtifactDigest, Applicable: false, Reasons: []string{"STATIC_OUT_OF_SCOPE"}}}, Reconciliations: []verify.AlertReconciliation{{AlertID: "alert-1", State: "UNRESOLVED", Code: "STILL_UNRESOLVED"}}}
	view := (Renderer{Width: 80}).Job(monitor.JobReport{Job: structJob(), Status: verify.AssessmentError, OperationCodes: []string{"FETCH_FAILED"}, Assessment: a})
	previous := -1
	for _, heading := range []string{"Policy rules\n", "Findings\n", "Assessment limitations\n", "Operational problems\n", "Early alert reconciliation\n", "Assurance\n"} {
		at := strings.Index(view, heading)
		if at <= previous {
			t.Fatalf("section %q missing/out of order: %s", heading, view)
		}
		previous = at
	}
	for _, code := range success {
		if strings.Contains(view, code) {
			t.Error("redundant success code", code)
		}
	}
	for _, want := range []string{"RULE", "ASSESSMENT", "HOST_EXECUTION_OUT_OF_SCOPE", "FUTURE_SUCCESS_CODE", "UNRESOLVED_RUNTIME_CANDIDATE", "Not applicable", "STATIC_OUT_OF_SCOPE", "FETCH_FAILED", "Core assessment: Inconclusive", "alert-1", "Unresolved"} {
		if !strings.Contains(view, want) {
			t.Errorf("meaningful detail %q suppressed: %s", want, view)
		}
	}
	if len(a.Rules[0].Reasons) != len(reasons) || a.Rules[0].Reasons[0] != success[0] {
		t.Fatal("renderer modified stored reasons")
	}
}

func TestP02AssuranceKeepsDistinctLimitsAndLossSemantics(t *testing.T) {
	dropped := uint64(7)
	a := verify.Assessment{Runtime: verify.RuntimeSummary{Coverage: "UNKNOWN", Gaps: []evidence.Gap{{Code: evidence.UnresolvedScope}, {Code: evidence.TruncatedRecord}}, SourceLoss: []verify.SourceLossReport{{Count: 9, Source: "sensor"}}, LocalDropped: &dropped, OmittedScopes: 3, OmittedLoss: 4}, Limitations: []string{"OBSERVE_ONLY_NO_RELEASE_AUTHORITY", "COVERAGE_AND_PRODUCER_AUTHENTICITY_NOT_ESTABLISHED", "ORIGINAL_CAPTURE_NOT_INDEPENDENTLY_REPLAYED", "ZIP_SELECTION_IS_A_WORKER_CLAIM", "PROVENANCE_UNAUTHENTICATED_NO_SLSA_LEVEL", "SBOM_PACKAGE_COVERAGE_NOT_VERIFIED", "FILE_INTENT_AND_TCP_ATTEMPT_NOT_COMPLETED_EFFECTS", "FUTURE_LIMITATION"}}
	view := (Renderer{}).Job(monitor.JobReport{Job: structJob(), Assessment: a})
	for _, want := range []string{"Runtime coverage: UNKNOWN", "Observation completeness has not been established.", "Retained observation gaps: 2 entries.", "Gap entries do not establish a lost-event count.", "UNRESOLVED_SCOPE", "TRUNCATED_RECORD", "1 source loss report retained", "7 locally dropped records", "3 runtime scope details omitted", "4 source loss details omitted", "Producer authenticity has not been established.", "Original capture was not independently replayed.", "ZIP selection is a Worker claim.", "No SLSA level is established.", "SBOM package coverage has not been verified.", "File write intent and TCP connection attempts do not prove completed effects.", "FUTURE_LIMITATION"} {
		if !strings.Contains(view, want) {
			t.Errorf("missing assurance fact %q: %s", want, view)
		}
	}
	if strings.Count(view, "Observation completeness has not been established.") != 1 || strings.Count(view, "no release authorization") != 1 || strings.Contains(view, "16 lost") {
		t.Fatal("duplicated assurance or invented loss total", view)
	}
}
