package terminal

import (
	"fmt"
	"strings"

	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/app/verify"
)

func (r Renderer) Job(report monitor.JobReport) string {
	var b strings.Builder
	name, shortened := presentation.SafeText(report.Job.Name, 256)
	fmt.Fprintf(&b, "Job %s · %s\n%s\n", report.Job.Build.Identity.JobID, name, r.verdict(report.Status))
	if report.Job.Build.PipelineID != "" {
		fmt.Fprintf(&b, "Pipeline %s · CI: %s\n", text(report.Job.Build.PipelineID), ciStatus(report.Job.Status))
	}
	if shortened {
		b.WriteString("Job name shortened for display; JSON preserves the stored value.\n")
	}
	if report.Status != report.Assessment.Status {
		fmt.Fprintf(&b, "Core assessment: %s; report also includes operational issues.\n", r.verdict(report.Assessment.Status))
	}
	if len(report.OperationCodes) > 0 {
		fmt.Fprintf(&b, "Operations: %s\n", codes(report.OperationCodes))
	}
	b.WriteString("\nPolicy rules\n")
	for _, rule := range report.Assessment.Rules {
		state := "Not applicable"
		if rule.Applicable {
			state = r.verdict(rule.Status)
		}
		fmt.Fprintf(&b, "%s (%s)  %s\n", text(rule.ID), text(string(rule.Type)), state)
		if len(rule.Reasons) > 0 {
			fmt.Fprintf(&b, "  %s\n", codes(rule.Reasons))
		}
		if rule.Omitted > 0 {
			fmt.Fprintf(&b, "  %d findings omitted from stored evidence\n", rule.Omitted)
		}
	}
	r.findings(&b, report.Assessment)
	if len(report.Assessment.Reconciliations) > 0 {
		b.WriteString("\nProvisional alert reconciliation\n")
		for _, value := range report.Assessment.Reconciliations[:min(10, len(report.Assessment.Reconciliations))] {
			states := map[string]string{"CONFIRMED": "Confirmed", "CORRECTED": "Corrected", "WITHDRAWN": "Withdrawn", "UNRESOLVED": "Unresolved"}
			fmt.Fprintf(&b, "%s: %s · %s\n", text(value.AlertID), states[value.State], reason(value.Code))
		}
		if n := len(report.Assessment.Reconciliations) - 10; n > 0 {
			fmt.Fprintf(&b, "+ %d more stored reconciliations; use --format json\n", n)
		}
	}
	r.assurance(&b, report.Assessment)

	return b.String()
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
	total, shown := 0, 0
	for _, rule := range a.Rules {
		total += len(rule.Findings)
	}
	if total == 0 {
		return
	}
	b.WriteString("\nFindings\n")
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
	b.WriteString("\nAssurance limits\n")
	runtimeAssurance(b, a.Runtime)
	if a.Origin != "" {
		fmt.Fprintf(b, "Provenance origin: %s\n", text(string(a.Origin)))
	}
	if a.ProvenanceState != "" {
		fmt.Fprintf(b, "Provenance availability: %s\n", text(a.ProvenanceState))
	}
	if len(a.ProvenanceIssues) > 0 {
		fmt.Fprintf(b, "Provenance issues: %s\n", codes(a.ProvenanceIssues))
	}
	for _, p := range a.Problems[:min(16, len(a.Problems))] {
		fmt.Fprintf(b, "%s: %s · %s\n", text(p.Domain), Verdict(p.Status), text(p.Code))
	}
	for _, limit := range a.Limitations[:min(16, len(a.Limitations))] {
		fmt.Fprintf(b, "%s\n", text(limit))
	}
	if n := len(a.Problems) - 16; n > 0 {
		fmt.Fprintf(b, "%d more stored problems; use --format json.\n", n)
	}
	if n := len(a.Limitations) - 16; n > 0 {
		fmt.Fprintf(b, "%d more stored limitations; use --format json.\n", n)
	}
	if a.InventoryComplete != nil && !*a.InventoryComplete {
		b.WriteString("Artifact inventory incomplete.\n")
	}
	if len(a.MissingSelectors) > 0 {
		fmt.Fprintf(b, "%d configured artifact selectors unresolved.\n", len(a.MissingSelectors))
	}
	if a.ProfileComplete != nil && !*a.ProfileComplete {
		b.WriteString("Supported provenance profile incomplete.\n")
	}
	b.WriteString("Provenance authentication is not performed by RABIV.\n")
	b.WriteString("Observe-only assessment; no release authorization.\nFull stored data: --format json\n")
}

func runtimeAssurance(b *strings.Builder, value verify.RuntimeSummary) {
	fmt.Fprintf(b, "Runtime coverage: %s\n", text(string(value.Coverage)))
	if len(value.Gaps) > 0 {
		fmt.Fprintf(b, "%d runtime observation gaps retained.\n", len(value.Gaps))
	}
	if len(value.SourceLoss) > 0 {
		fmt.Fprintf(b, "%d source loss reports retained.\n", len(value.SourceLoss))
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
