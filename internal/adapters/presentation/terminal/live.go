package terminal

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
)

func (r Renderer) Live(s presentation.Snapshot, remaining time.Duration, spin string) string {
	return r.live(s, remaining, spin, "")
}

func (r Renderer) live(s presentation.Snapshot, remaining time.Duration, spin, notice string) string {
	capture := r.captureHeading(s, remaining, spin)
	warnings := r.liveWarnings(s, notice, false)
	jobs := r.jobPanel(s, -1)
	alerts := r.liveAlerts(s, -1)
	if warnings != "" {
		warnings = "\n" + warnings
	}
	if s.Phase == "CAPTURING" {
		jobs = "\n" + jobs
	}
	if alerts != "" {
		alerts = "\n" + alerts
	}
	var evaluation strings.Builder
	r.checkpoints(&evaluation, s.Checkpoints)
	eval := ansi.Wrap(evaluation.String(), r.width(), "")
	footer := "\nCtrl+C to detach\n"
	if r.Height <= 0 || physicalLines(capture, warnings, jobs, alerts, eval, footer) <= r.Height {
		return capture + warnings + jobs + alerts + eval + footer
	}
	return r.constrainedLive(s, notice, capture, eval)
}

func (r Renderer) constrainedLive(s presentation.Snapshot, notice, capture, evaluation string) string {
	capture = tightLines(capture)
	warnings := tightLines(r.liveWarnings(s, notice, false))
	eval := r.compactEvaluation(s.Checkpoints, false)
	jobs, alerts := r.jobPanel(s, 0), r.liveAlerts(s, 0)
	footer := "Ctrl+C to detach\n"
	if physicalLines(capture, warnings, jobs, alerts, eval, footer) > r.Height {
		warnings = tightLines(r.liveWarnings(s, notice, true))
	}
	if physicalLines(capture, warnings, jobs, alerts, eval, footer) > r.Height {
		eval = r.compactEvaluation(s.Checkpoints, true)
	}
	if physicalLines(capture, warnings, jobs, alerts, eval, footer) > r.Height {
		jobs = r.compactJobCounts(s)
	}
	if physicalLines(capture, warnings, jobs, alerts, eval, footer) > r.Height {
		// The supported test sizes retain all warning categories. For smaller
		// windows, disclose the limitation instead of handing clipped text to Tea.
		return r.insufficientSpace(capture)
	}
	remaining := r.Height - physicalLines(capture, warnings, jobs, alerts, eval, footer)
	// Reserve warnings and evaluation failures first, then admit whole alert
	// summaries before job rows. Neither source/projection omission count changes.
	moreAlerts := r.liveAlerts(s, physicalLines(alerts)+remaining)
	remaining -= physicalLines(moreAlerts) - physicalLines(alerts)
	alerts = moreAlerts
	moreJobs := r.jobPanel(s, physicalLines(jobs)+remaining)
	if physicalLines(moreJobs) <= physicalLines(jobs)+remaining {
		remaining -= physicalLines(moreJobs) - physicalLines(jobs)
		jobs = moreJobs
	}
	fullEvaluation := tightLines(evaluation)
	if physicalLines(fullEvaluation) <= physicalLines(eval)+remaining {
		eval = fullEvaluation
	}
	return capture + warnings + jobs + alerts + eval + footer
}

func (r Renderer) captureHeading(s presentation.Snapshot, remaining time.Duration, spin string) string {
	var b strings.Builder
	phase, kind := liveHeading(s, remaining)
	if s.Phase != "CAPTURING" && s.Phase != "STARTING" && s.Capture != nil {
		outcome, outcomeKind := "Capture completion unconfirmed", "warning"
		switch s.Capture.Outcome {
		case "SUCCEEDED":
			outcome, outcomeKind = "Capture completed", "complete"
		case "FAILED":
			outcome = "Capture did not complete successfully"
		}
		b.WriteString(r.paint(outcome, outcomeKind) + "\n\n")
	}
	if spin != "" && s.Phase != "CAPTURING" {
		phase = spin + " " + phase
	}
	b.WriteString(r.paint(phase, kind) + "\n")
	r.capturePanel(&b, s, remaining, spin)
	return ansi.Wrap(b.String(), r.width(), "")
}

func (r Renderer) liveWarnings(s presentation.Snapshot, notice string, compact bool) string {
	var b strings.Builder
	if s.DiscoveryIncomplete {
		b.WriteString(r.paint("Discovery incomplete. Additional CI jobs may not have been discovered.", "warning") + "\n")
	}
	if notice != "" {
		b.WriteString(text(notice) + "\n")
	}
	bindings := 0
	for _, job := range s.Jobs.Rows {
		if job.Binding != "MATCHED" {
			bindings++
		}
	}
	if compact {
		details := len(s.Limits.Codes)
		if s.Limits.DisplayTruncated > 0 {
			details++
		}
		if bindings > 0 {
			details++
		}
		if details > 0 {
			fmt.Fprintf(&b, "%d warning details omitted\n", details)
		}
	} else {
		if s.Limits.DisplayTruncated > 0 {
			fmt.Fprintf(&b, "%d display entries shortened\n", s.Limits.DisplayTruncated)
		}
		if len(s.Limits.Codes) > 0 {
			fmt.Fprintf(&b, "Live data limitations: %s\n", codes(s.Limits.Codes))
		}
		if bindings > 0 {
			fmt.Fprintf(&b, "%d job binding notices\n", bindings)
		}
	}
	return ansi.Wrap(b.String(), r.width(), "")
}

func (r Renderer) liveAlerts(s presentation.Snapshot, budget int) string {
	var heading strings.Builder
	r.checkpointAlerts(&heading, s.Checkpoints, s.Alerts.Total, true)
	header := ansi.Wrap(heading.String(), r.width(), "")
	rows := make([]string, 0, len(s.Alerts.Recent))
	for _, a := range s.Alerts.Recent {
		row := fmt.Sprintf("  Job %s · %s (%s)\n    %s · %s · %s\n", a.JobID, text(a.RuleID), text(a.RuleType), text(a.Kind), alertValue(a), a.At.UTC().Format("15:04:05.000 UTC"))
		rows = append(rows, ansi.Wrap(row, r.width(), ""))
	}
	footer := func(shown int) string {
		hidden := len(rows) - shown
		switch {
		case hidden > 0:
			return ansi.Wrap(fmt.Sprintf("%d earlier + %d recent omitted\n", s.Alerts.DetailsOmitted, hidden), r.width(), "")
		case s.Alerts.DetailsOmitted > 0:
			return ansi.Wrap(fmt.Sprintf("%d earlier alert summaries not displayed\n", s.Alerts.DetailsOmitted), r.width(), "")
		default:
			return ""
		}
	}
	return fitLiveRows(header, rows, footer, budget)
}

func (r Renderer) compactEvaluation(c presentation.Checkpoints, omitCounters bool) string {
	var b strings.Builder
	b.WriteString(r.bold("Early evaluation"))
	if omitCounters && c.Failed > 0 {
		fmt.Fprintf(&b, ": %d failed", c.Failed)
	}
	b.WriteByte('\n')
	switch {
	case c.Enabled == nil:
		b.WriteString("Availability not established.\n")
	case !*c.Enabled:
		b.WriteString("Disabled.\n")
	}
	if !omitCounters && (c.Enabled != nil && *c.Enabled || c.Completed > 0 || c.Skipped > 0 || c.Failed > 0) {
		fmt.Fprintf(&b, "%d completed · %d skipped · %d failed\n", c.Completed, c.Skipped, c.Failed)
	}
	if checkpointPublicationLimited(c) {
		fmt.Fprintf(&b, "Publication: %d failed", c.Capture.Failed)
		if c.Capture.Exhausted {
			b.WriteString("; exhausted")
		}
		b.WriteByte('\n')
	}
	if c.Omitted > 0 {
		fmt.Fprintf(&b, "%d %s omitted\n", c.Omitted, plural(c.Omitted, "finding"))
	}
	if len(c.Codes) > 0 || omitCounters {
		b.WriteString("Evaluation details omitted.\n")
	}
	return ansi.Wrap(b.String(), r.width(), "")
}

func (r Renderer) compactJobCounts(s presentation.Snapshot) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Jobs · %d\n", s.Jobs.Admitted)
	if s.Phase == "CAPTURING" && len(s.Jobs.Rows) > 0 {
		fmt.Fprintf(&b, "+ %d more display rows\n", len(s.Jobs.Rows))
	}
	if s.Jobs.Omitted > 0 {
		fmt.Fprintf(&b, "Projection rows omitted: %d\n", s.Jobs.Omitted)
	}
	return ansi.Wrap(b.String(), r.width(), "")
}

// Each row is already wrapped; only the small count/footer is reconsidered.
// Admission is linear and cannot split an identity or detach an omission notice.
func fitLiveRows(header string, rows []string, footer func(int) string, budget int) string {
	var b strings.Builder
	b.WriteString(header)
	shown, used := 0, physicalLines(header)
	for i, row := range rows {
		cost := physicalLines(row)
		if budget >= 0 && used+cost+physicalLines(footer(i+1)) > budget {
			break
		}
		b.WriteString(row)
		used += cost
		shown++
	}
	b.WriteString(footer(shown))
	return b.String()
}

func physicalLines(parts ...string) int {
	n := 0
	for _, part := range parts {
		if part != "" {
			n += strings.Count(strings.TrimSuffix(part, "\n"), "\n") + 1
		}
	}
	return n
}

func tightLines(s string) string {
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(ansi.Strip(line)) != "" {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

func (r Renderer) insufficientSpace(capture string) string {
	const notice = "Warnings/details omitted; resize.\n"
	if physicalLines(capture, ansi.Wrap(notice, r.width(), "")) <= r.Height {
		return capture + ansi.Wrap(notice, r.width(), "")
	}
	return "View too small; resize.\n"
}
