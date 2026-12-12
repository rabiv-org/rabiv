package terminal

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/domain/provenance"
)

func (r Renderer) Job(report monitor.JobReport) string {
	var b strings.Builder
	name, shortened := presentation.SafeText(report.Job.Name, 256)
	fmt.Fprintf(&b, "Job %s · %s\n%s\n", report.Job.Build.Identity.JobID, name, r.verdict(report.Status))
	if report.Job.Build.PipelineID != "" {
		fmt.Fprintf(&b, "Pipeline %s · CI status: %s\n", text(report.Job.Build.PipelineID), r.styledCIStatus(report.Job.Status))
	}
	if shortened {
		b.WriteString("Job name shortened for display; JSON preserves the stored value.\n")
	}
	for _, code := range report.OperationCodes[:min(16, len(report.OperationCodes))] {
		if code == "RUNNER_BINDING_RESOLVED" {
			b.WriteString(reason(code) + "\n")
		}
	}
	r.policyRules(&b, report.Assessment.Rules)
	r.findings(&b, report.Assessment)
	r.assessmentLimitations(&b, report.Assessment)
	r.operationalProblems(&b, report)
	if len(report.Assessment.Reconciliations) > 0 {
		b.WriteString("\nEarly alert reconciliation\n")
		for _, value := range report.Assessment.Reconciliations[:min(10, len(report.Assessment.Reconciliations))] {
			states := map[string]string{"CONFIRMED": "Confirmed", "CORRECTED": "Corrected", "WITHDRAWN": "Withdrawn", "UNRESOLVED": "Unresolved"}
			fmt.Fprintf(&b, "%s: %s · %s\n", text(value.AlertID), states[value.State], reason(value.Code))
		}
		if n := len(report.Assessment.Reconciliations) - 10; n > 0 {
			fmt.Fprintf(&b, "+ %d more stored reconciliations; use --format json\n", n)
		}
	}
	r.assurance(&b, report.Assessment)
	return ansi.Wrap(b.String(), r.width(), "")
}

func (r Renderer) policyRules(b *strings.Builder, rules []verify.RuleResult) {
	b.WriteString("\n" + r.bold("Policy rules") + "\n")
	width := len("RULE")
	for _, rule := range rules {
		width = max(width, ansi.StringWidth(text(rule.ID)))
	}
	wide := r.width() >= width+2+len("No violation observed")
	if wide && len(rules) > 0 {
		fmt.Fprintf(b, "%s  ASSESSMENT\n", pad("RULE", width))
	}
	for _, rule := range rules {
		state := "Not applicable"
		if rule.Applicable {
			state = r.verdict(rule.Status)
		}
		if wide {
			fmt.Fprintf(b, "%s  %s\n", pad(text(rule.ID), width), state)
		} else {
			fmt.Fprintf(b, "%s\n  %s\n", text(rule.ID), state)
		}
		fmt.Fprintf(b, "  %s\n", text(string(rule.Type)))
	}
}

func ruleReasons(values []string) []string {
	kept := make([]string, 0, len(values))
	for _, code := range values {
		switch code {
		case "OBSERVATIONAL_CHECK_EVALUATED", "SUBJECT_DIGEST_MATCHES_CLAIM", "SUPPORTED_PROVENANCE_PRESENT", "SUPPORTED_PROFILE_COMPLETE", "SBOM_BINDING_VALIDATED":
		default:
			kept = append(kept, code)
		}
	}
	return kept
}

func ruleDetails(b *strings.Builder, rules []verify.RuleResult, violated bool) {
	for _, rule := range rules {
		if (rule.Status == verify.Violation) != violated {
			continue
		}
		if kept := ruleReasons(rule.Reasons); len(kept) > 0 {
			fmt.Fprintf(b, "%s: %s\n", text(rule.ID), codes(kept))
		}
		if rule.Omitted > 0 {
			fmt.Fprintf(b, "%s: %d %s omitted from stored evidence\n", text(rule.ID), rule.Omitted, plural(rule.Omitted, "finding"))
		}
	}
}

func (r Renderer) assessmentLimitations(b *strings.Builder, a verify.Assessment) {
	var details strings.Builder
	ruleDetails(&details, a.Rules, false)
	for _, p := range a.Problems[:min(16, len(a.Problems))] {
		if p.Status != verify.AssessmentError {
			fmt.Fprintf(&details, "%s: %s · %s\n", text(p.Domain), Verdict(p.Status), reason(p.Code))
		}
	}
	if n := len(a.Problems) - 16; n > 0 {
		fmt.Fprintf(&details, "%d more stored problems; use --format json.\n", n)
	}
	if details.Len() > 0 {
		b.WriteString("\nAssessment limitations\n" + details.String())
	}
}

func (r Renderer) operationalProblems(b *strings.Builder, report monitor.JobReport) {
	var details strings.Builder
	var operations []string
	for _, code := range report.OperationCodes[:min(16, len(report.OperationCodes))] {
		if code != "RUNNER_BINDING_RESOLVED" {
			operations = append(operations, code)
		}
	}
	if len(operations) > 0 {
		details.WriteString(codes(operations) + "\n")
	}
	if n := len(report.OperationCodes) - 16; n > 0 {
		fmt.Fprintf(&details, "%d more stored operation codes; use --format json.\n", n)
	}
	for _, p := range report.Assessment.Problems[:min(16, len(report.Assessment.Problems))] {
		if p.Status == verify.AssessmentError {
			fmt.Fprintf(&details, "%s: %s · %s\n", text(p.Domain), Verdict(p.Status), reason(p.Code))
		}
	}
	if report.Status != report.Assessment.Status {
		fmt.Fprintf(&details, "Core assessment: %s\n", r.verdict(report.Assessment.Status))
	}
	if details.Len() > 0 {
		b.WriteString("\nOperational problems\n" + details.String())
	}
}

func findingPriority(rule verify.RuleResult, status verify.Status) int {
	if rule.Status == verify.Violation {
		return 0
	}
	if rule.Status == status {
		return 1
	}
	return 2
}

func (r Renderer) findings(b *strings.Builder, a verify.Assessment) {
	var details strings.Builder
	ruleDetails(&details, a.Rules, true)
	total, shown := 0, 0
	for _, rule := range a.Rules {
		total += len(rule.Findings)
	}
	if total == 0 && details.Len() == 0 {
		return
	}
	b.WriteString("\nFindings\n")
	b.WriteString(details.String())
	for priority := 0; priority < 3; priority++ {
		for _, rule := range a.Rules {
			if findingPriority(rule, a.Status) != priority {
				continue
			}
			for _, f := range rule.Findings {
				if shown == 10 {
					break
				}
				fmt.Fprintf(b, "%s · %s\n", text(rule.ID), finding(f))
				shown++
			}
		}
	}
	if total > shown {
		fmt.Fprintf(b, "%d additional stored findings not displayed; use --format json.\n", total-shown)
	}
}

func finding(f verify.Finding) string {
	var b strings.Builder
	label := map[string]string{"PROCESS_EXEC": "Process observed", "PROCESS_EXIT": "Process exit observed", "FILE_WRITE_INTENT": "File write intent", "TCP_CONNECT": "TCP connection attempt"}[string(f.Kind)]
	if label != "" {
		fmt.Fprintf(&b, "%s: %s", label, text(f.Value))
	} else if f.Value != "" {
		b.WriteString(text(f.Value))
	}
	if f.Port != 0 {
		fmt.Fprintf(&b, ":%d", f.Port)
	}
	if f.Subject != "" {
		fmt.Fprintf(&b, "Subject: %s", text(f.Subject))
	}
	if f.Actual != nil {
		fmt.Fprintf(&b, " actual %s:%s", text(f.Actual.Algorithm), text(f.Actual.Value))
	}
	if f.Claimed != nil {
		fmt.Fprintf(&b, " claimed %s:%s", text(f.Claimed.Algorithm), text(f.Claimed.Value))
	}
	if f.At != nil {
		fmt.Fprintf(&b, " · %s", f.At.UTC().Format("15:04:05.000 UTC"))
	}
	if b.Len() == 0 {
		return "Recorded finding; inspect --format json for details"
	}
	return b.String()
}

func (r Renderer) assurance(b *strings.Builder, a verify.Assessment) {
	b.WriteString("\nAssurance\n")
	runtimeAssurance(b, a.Runtime)
	if a.Origin != "" {
		origin := map[provenance.OriginStatus]string{provenance.OriginNotChecked: "Not checked", provenance.OriginUnauthenticated: "Unauthenticated", provenance.OriginAuthenticated: "Authenticated"}[a.Origin]
		if origin == "" {
			origin = text(string(a.Origin))
		}
		fmt.Fprintf(b, "Provenance origin: %s\n", origin)
	}
	if a.ProvenanceState != "" {
		fmt.Fprintf(b, "Provenance availability: %s\n", text(a.ProvenanceState))
	}
	if len(a.ProvenanceIssues) > 0 {
		fmt.Fprintf(b, "Provenance issues: %s\n", codes(a.ProvenanceIssues))
	}
	assuranceLimitations(b, a)
	if n := len(a.Limitations) - 16; n > 0 {
		fmt.Fprintf(b, "%d more stored limitations; use --format json.\n", n)
	}
	if a.InventoryComplete != nil && !*a.InventoryComplete {
		b.WriteString("Artifact inventory incomplete.\n")
	}
	if len(a.MissingSelectors) > 0 {
		fmt.Fprintf(b, "%d configured artifact %s unresolved.\n", len(a.MissingSelectors), plural(uint64(len(a.MissingSelectors)), "selector"))
	}
	if a.ProfileComplete != nil && !*a.ProfileComplete {
		b.WriteString("Supported provenance profile incomplete.\n")
	}
	if a.Origin != provenance.OriginUnauthenticated {
		b.WriteString("Provenance authentication is not performed by RABIV.\n")
	}
	b.WriteString("Observational assessment; no release authorization.\nFull stored data: --format json\n")
}

func assuranceLimitations(b *strings.Builder, a verify.Assessment) {
	labels := map[string][]string{
		"OBSERVE_ONLY_NO_RELEASE_AUTHORITY":                  {"Observational assessment; no release authorization."},
		"COVERAGE_AND_PRODUCER_AUTHENTICITY_NOT_ESTABLISHED": {"Observation completeness has not been established.", "Producer authenticity has not been established."},
		"ORIGINAL_CAPTURE_NOT_INDEPENDENTLY_REPLAYED":        {"Original capture was not independently replayed."},
		"ZIP_SELECTION_IS_A_WORKER_CLAIM":                    {"ZIP selection is a Worker claim."},
		"PROVENANCE_UNAUTHENTICATED_NO_SLSA_LEVEL":           {"No SLSA level is established."},
		"SBOM_PACKAGE_COVERAGE_NOT_VERIFIED":                 {"SBOM package coverage has not been verified."},
		"FILE_INTENT_AND_TCP_ATTEMPT_NOT_COMPLETED_EFFECTS":  {"File write intent and TCP connection attempts do not prove completed effects."},
	}
	seen := map[string]bool{"Observational assessment; no release authorization.": true}
	if a.Runtime.Coverage == evidence.CoverageUnknown {
		seen["Observation completeness has not been established."] = true
	}
	for _, code := range a.Limitations[:min(16, len(a.Limitations))] {
		lines, known := labels[code]
		if !known {
			b.WriteString(text(code) + "\n")
			continue
		}
		for _, line := range lines {
			if !seen[line] {
				b.WriteString(line + "\n")
				seen[line] = true
			}
		}
	}
}

func runtimeAssurance(b *strings.Builder, value verify.RuntimeSummary) {
	fmt.Fprintf(b, "Runtime coverage: %s\n", text(string(value.Coverage)))
	if value.Coverage == evidence.CoverageUnknown {
		b.WriteString("Observation completeness has not been established.\n")
	}
	if len(value.Gaps) > 0 {
		fmt.Fprintf(b, "Retained observation gaps: %d %s.\n", len(value.Gaps), entryNoun(len(value.Gaps)))
		for _, gap := range value.Gaps[:min(16, len(value.Gaps))] {
			fmt.Fprintf(b, "  %s\n", reason(string(gap.Code)))
		}
		if n := len(value.Gaps) - 16; n > 0 {
			fmt.Fprintf(b, "%d more stored observation-gap entries; use --format json.\n", n)
		}
		b.WriteString("Gap entries do not establish a lost-event count.\n")
	}
	if len(value.SourceLoss) > 0 {
		fmt.Fprintf(b, "%d source loss %s retained.\n", len(value.SourceLoss), plural(uint64(len(value.SourceLoss)), "report"))
	}
	if value.OmittedScopes > 0 {
		fmt.Fprintf(b, "%d runtime scope details omitted from stored evidence.\n", value.OmittedScopes)
	}
	if value.OmittedLoss > 0 {
		fmt.Fprintf(b, "%d source loss details omitted from stored evidence.\n", value.OmittedLoss)
	}
	if value.LocalDropped != nil {
		fmt.Fprintf(b, "%d locally dropped records reported.\n", *value.LocalDropped)
	}
}
