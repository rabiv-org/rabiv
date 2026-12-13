// Package terminal renders untrusted display data; it supplies no verification facts.
package terminal

import (
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/progress"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/app/verify"
)

type Renderer struct {
	Color, Dark   bool
	Width, Height int
}

func (r Renderer) paint(s, kind string) string {
	if !r.Color {
		return s
	}
	if color := r.palette(kind); color != "" {
		style := lipgloss.NewStyle().Foreground(lipgloss.Color(color))
		lines := strings.Split(s, "\n")
		// Multiline styling pads short/empty lines; color must not change text.
		for i, line := range lines {
			if line != "" {
				lines[i] = style.Render(line)
			}
		}
		return strings.Join(lines, "\n")
	}
	return s
}

func (r Renderer) palette(kind string) string {
	colors := map[string]string{"active": "#286bb0", "warning": "#a66912", "error": "#c43e49", "complete": "#27844b"}
	if r.Dark {
		colors = map[string]string{"active": "#75b4f2", "warning": "#e7b454", "error": "#f78086", "complete": "#78cf98"}
	}
	return colors[kind]
}

func (r Renderer) bold(s string) string {
	if !r.Color {
		return s
	}
	return lipgloss.NewStyle().Bold(true).Render(s)
}

func (r Renderer) width() int {
	if r.Width <= 0 {
		return 80
	}
	return r.Width
}

func pad(s string, width int) string {
	return s + strings.Repeat(" ", max(0, width-ansi.StringWidth(s)))
}

func (r Renderer) pair(left, right string) string {
	space := r.width() - ansi.StringWidth(left) - ansi.StringWidth(right)
	if space < 2 {
		return left + "\n" + right + "\n"
	}
	return left + strings.Repeat(" ", space) + right + "\n"
}

func plural(n uint64, singular string) string {
	if n == 1 {
		return singular
	}
	return singular + "s"
}

func text(s string) string { safe, _ := presentation.SafeText(s, 256); return safe }

func Verdict(s verify.Status) string {
	switch s {
	case verify.NoViolationObserved:
		return "No violation observed"
	case verify.Violation:
		return "Violation"
	case verify.Inconclusive:
		return "Inconclusive"
	case verify.AssessmentError:
		return "Error"
	default:
		return "Not assessed"
	}
}

func (r Renderer) verdict(s verify.Status) string {
	kind := ""
	if s == verify.Violation || s == verify.AssessmentError {
		kind = "error"
	}
	if s == verify.Inconclusive {
		kind = "warning"
	}
	return r.paint(Verdict(s), kind)
}

func (r Renderer) rowLimit() int {
	if r.Height <= 0 {
		return 20
	}
	return min(100, max(1, (r.Height-14)/3))
}

func (r Renderer) Summary(s monitor.Summary) string {
	return r.summary(s, r.rowLimit())
}

// A final watch handoff scrolls normally after terminal restoration. Its job
// rows are bounded by DecodeSummary, not the live viewport or report preview.
func (r Renderer) finalSummary(s monitor.Summary) string {
	return r.summary(s, len(s.Jobs))
}

func (r Renderer) summary(s monitor.Summary, limit int) string {
	var b strings.Builder
	completion := r.paint("Incomplete", "warning")
	if s.Complete() {
		completion = r.paint("Completed", "complete")
	}
	b.WriteString(r.pair(r.bold("Session summary"), completion))
	elapsed := "Elapsed time unavailable"
	if !s.FinishedAt.Before(s.StartedAt) {
		elapsed = s.FinishedAt.Sub(s.StartedAt).Round(time.Second).String() + " elapsed"
	}
	fmt.Fprintf(&b, "%s\n%s · %s\n\n", s.SessionID, s.StartedAt.UTC().Format("02 Jan 2006, 15:04 UTC"), elapsed)
	stats := presentation.Brief(s)
	violations := fmt.Sprintf("%d %s", stats.Violations, plural(uint64(stats.Violations), "violation"))
	if stats.Violations > 0 {
		violations = r.paint(violations, "error")
	}
	b.WriteString(r.pair(fmt.Sprintf("%d of %d assessed", stats.Assessed, stats.Admitted), violations) + "\n")
	r.summaryJobs(&b, s.Jobs, limit)
	if extra := len(s.Jobs) - limit; extra > 0 {
		fmt.Fprintf(&b, "+ %d more %s; use --format json for the complete stored summary\n", extra, plural(uint64(extra), "job"))
	}
	if len(s.Jobs) == 0 {
		b.WriteString("No jobs assessed.\nNo jobs were admitted during this session.\n")
	}
	if s.DiscoveryIncomplete {
		b.WriteString("\n" + r.paint("Discovery incomplete\n", "warning"))
		b.WriteString("Additional CI jobs may not have been discovered.\nThe results above cover admitted jobs only.\n")
	}
	if s.Interrupted {
		b.WriteString(r.paint("Monitoring was interrupted.\n", "warning"))
	}
	if s.ExcludedObservations > 0 || len(s.Excluded) > 0 {
		fmt.Fprintf(&b, "%d excluded %s · %d retained %s\nCounts do not represent unique jobs.\n", s.ExcludedObservations, plural(s.ExcludedObservations, "observation"), len(s.Excluded), entryNoun(len(s.Excluded)))
	}
	if s.ExcludedTruncated {
		b.WriteString("Excluded discovery details were truncated.\n")
	}
	if len(s.Codes) > 0 {
		fmt.Fprintf(&b, "Session issues: %s\n", codes(s.Codes))
	}
	r.checkpoints(&b, summaryCheckpoints(s.Provisional))
	r.checkpointAlerts(&b, summaryCheckpoints(s.Provisional), s.Provisional.Alerts, false)
	if job := inspectionJob(s.Jobs); job != "" {
		fmt.Fprintf(&b, "\nrabiv report show --session %s --job %s\n", s.SessionID, job)
	}
	return ansi.Wrap(b.String(), r.width(), "")
}

func entryNoun(n int) string {
	if n == 1 {
		return "entry"
	}
	return "entries"
}

func (r Renderer) summaryJobs(b *strings.Builder, jobs []monitor.JobSummary, limit int) {
	rows := jobs[:min(len(jobs), limit)]
	idWidth := len("JOB ID")
	for _, row := range rows {
		idWidth = max(idWidth, ansi.StringWidth(row.JobID))
	}
	wide := r.width() >= idWidth+2+len("No violation observed")
	if len(rows) > 0 && wide {
		fmt.Fprintf(b, "%s  ASSESSMENT\n", pad("JOB ID", idWidth))
	}
	for _, row := range rows {
		status := "Not assessed"
		if row.State == "ASSESSED" {
			status = r.verdict(row.Status)
		}
		if wide {
			fmt.Fprintf(b, "%s  %s\n", pad(row.JobID, idWidth), status)
		} else {
			fmt.Fprintf(b, "Job %s\n  %s\n", row.JobID, status)
		}
		if len(row.Codes) > 0 {
			fmt.Fprintf(b, "  %s\n", codes(row.Codes))
		}
	}
}

func inspectionJob(jobs []monitor.JobSummary) string {
	first := ""
	for _, row := range jobs {
		if row.State != "ASSESSED" || row.Report == nil || row.Report.Validate() != nil {
			continue
		}
		if row.Status == verify.Violation {
			return row.JobID
		}
		if first == "" {
			first = row.JobID
		}
	}
	return first
}

func (r Renderer) History(h presentation.History) string {
	var b strings.Builder
	b.WriteString(r.bold("Sessions") + "\n\n")
	wide := r.width() >= 55
	if wide && len(h.Sessions) > 0 {
		fmt.Fprintf(&b, "%s%s%sRESULT\n", pad("STARTED (UTC)", 20), pad("ASSESSED", 11), pad("VIOLATIONS", 14))
	}
	for _, s := range h.Sessions {
		state := "Incomplete"
		if s.Complete {
			state = r.paint("Completed", "complete")
		} else {
			state = r.paint(state, "warning")
		}
		if wide {
			fmt.Fprintf(&b, "%s%s%s%s\n", pad(s.StartedAt.UTC().Format("02 Jan 2006 15:04"), 20), pad(fmt.Sprintf("%d/%d", s.Assessed, s.Admitted), 11), pad(fmt.Sprint(s.Violations), 14), state)
		} else {
			fmt.Fprintf(&b, "%s\nStarted (UTC): %s\nAssessed: %d/%d\nViolations: %d\n", state, s.StartedAt.UTC().Format("02 Jan 2006 15:04"), s.Assessed, s.Admitted, s.Violations)
		}
		fmt.Fprintf(&b, "%s\n\n", s.SessionID)
	}
	if len(h.Sessions) == 0 && !h.Partial {
		b.WriteString("No committed sessions.\n")
	}
	if h.Partial {
		fmt.Fprintf(&b, "History search incomplete: %d entries examined; %d missing, %d invalid, %d unavailable. Results cover the examined entries only.\n", h.Scanned, h.Missing, h.Invalid, h.Unavailable)
	}
	if h.Truncated {
		b.WriteString("Additional committed sessions not displayed because of --limit.\n")
	}
	if len(h.Sessions) > 0 {
		fmt.Fprintf(&b, "Showing %d %s", len(h.Sessions), plural(uint64(len(h.Sessions)), "session"))
		if h.Partial {
			b.WriteString(" from the scanned entries")
		}
		b.WriteString("\n\nOpen a session: rabiv report show --session ID\n")
	}
	return ansi.Wrap(b.String(), r.width(), "")
}

func liveHeading(s presentation.Snapshot, remaining time.Duration) (string, string) {
	phases := map[string]string{"STARTING": "Starting monitor", "CAPTURING": "Capturing", "DRAINING": "Finishing discovery", "ACQUIRING": "Acquiring artifacts", "PROCESSING_RUNTIME": "Processing runtime evidence", "PROCESSING_STATIC": "Processing static evidence", "ASSESSING": "Assessing jobs", "FINALIZING": "Finalizing session", "TERMINAL": "Reading committed summary"}
	if s.Phase == "CAPTURING" && s.Capture != nil {
		switch s.Capture.Outcome {
		case "SUCCEEDED":
			return "Capture completed", "complete"
		case "FAILED":
			return "Capture did not complete successfully", "warning"
		case "UNCONFIRMED", "INTERRUPTED":
			return "Capture completion unconfirmed", "warning"
		}
		if remaining <= 0 {
			return "Finishing capture", "active"
		}
	}
	return phases[s.Phase], "active"
}

func (r Renderer) capturePanel(b *strings.Builder, s presentation.Snapshot, remaining time.Duration, spin string) {
	if s.Phase == "STARTING" {
		b.WriteString("Waiting for capture readiness.\n")
	}
	if s.Capture == nil || s.Phase != "CAPTURING" || s.Capture.Outcome != "PENDING" {
		return
	}
	if remaining > 0 {
		b.WriteString("\nEstimated time remaining\n")
	}
	b.WriteString(r.bold(countdown(remaining)) + "\n")
	bar := progress.New(progress.WithWidth(min(60, max(1, r.width()-2))), progress.WithFillCharacters('━', '─'), progress.WithoutPercentage())
	bar.FullColor = lipgloss.Color(r.palette("active"))
	bar.EmptyColor = lipgloss.Color("#546373")
	if r.Dark {
		bar.EmptyColor = lipgloss.Color("#9baabd")
	}
	fraction := 1 - remaining.Seconds()/float64(*s.Capture.DurationSeconds)
	view := bar.ViewAs(max(0, min(1, fraction)))
	if !r.Color {
		view = ansi.Strip(view)
	}
	b.WriteString(view + "\n")
	if remaining <= 0 {
		b.WriteString("\n")
		if spin != "" {
			b.WriteString(r.paint(spin, "active") + " ")
		}
		b.WriteString("Waiting for capture completion acknowledgement.\n")
	} else if s.Jobs.Admitted == 0 && s.Capture.Ready != nil && *s.Capture.Ready {
		b.WriteString("Capture ready. Start the intended CI jobs now.\n")
	}
}

func (r Renderer) jobPanel(s presentation.Snapshot, budget int) string {
	var heading strings.Builder
	var rows []string
	shortened := []int{0}
	switch {
	case s.Phase != "CAPTURING":
		fmt.Fprintf(&heading, "%d %s admitted\n", s.Jobs.Admitted, plural(uint64(s.Jobs.Admitted), "job"))
	case s.Jobs.Admitted == 0:
		heading.WriteString("No jobs admitted yet.\n")
	default:
		fmt.Fprintf(&heading, "Jobs · %d\n", s.Jobs.Admitted)
		rows, shortened = r.liveJobRows(s.Jobs)
	}
	footer := func(shown int) string {
		var b strings.Builder
		if shortened[shown] > 0 {
			fmt.Fprintf(&b, "%d job %s shortened for display.\n", shortened[shown], plural(uint64(shortened[shown]), "name"))
		}
		if hidden := len(s.Jobs.Rows) - shown; s.Phase == "CAPTURING" && hidden > 0 {
			fmt.Fprintf(&b, "+ %d more display rows\n", hidden)
		}
		if s.Jobs.Omitted > 0 {
			fmt.Fprintf(&b, "%d job rows omitted from live projection\n", s.Jobs.Omitted)
		}
		return ansi.Wrap(b.String(), r.width(), "")
	}
	return fitLiveRows(ansi.Wrap(heading.String(), r.width(), ""), rows, footer, budget)
}

type jobColumns struct {
	id, name int
	wide     bool
}

func (r Renderer) liveJobRows(jobs presentation.Jobs) ([]string, []int) {
	limit := min(len(jobs.Rows), r.rowLimit())
	columns := jobColumns{id: len("JOB ID")}
	ciWidth := len("CI STATUS")
	for _, j := range jobs.Rows[:limit] {
		columns.id = max(columns.id, ansi.StringWidth(j.ID))
		ciWidth = max(ciWidth, ansi.StringWidth(ciStatus(j.CIStatus)))
	}
	columns.name = min(32, r.width()-columns.id-ciWidth-4)
	columns.wide = r.width() >= 60 && columns.name >= 8
	rows := make([]string, 0, limit)
	shortened := []int{0}
	for i, j := range jobs.Rows[:limit] {
		row, cut := r.liveJobRow(j, columns)
		if i == 0 && columns.wide {
			row = fmt.Sprintf("%s  %s  CI STATUS\n", pad("JOB ID", columns.id), pad("NAME", columns.name)) + row
		}
		rows = append(rows, ansi.Wrap(row, r.width(), ""))
		shortened = append(shortened, shortened[i])
		if cut {
			shortened[i+1]++
		}
	}
	return rows, shortened
}

func (r Renderer) liveJobRow(j presentation.Job, columns jobColumns) (string, bool) {
	var b strings.Builder
	name := text(j.Name)
	available := max(1, r.width()-2)
	if columns.wide {
		available = columns.name
	}
	display := ansi.Truncate(name, available, "…")
	if columns.wide {
		fmt.Fprintf(&b, "%s  %s  %s", pad(j.ID, columns.id), pad(display, columns.name), r.styledCIStatus(j.CIStatus))
	} else {
		fmt.Fprintf(&b, "%s\n  %s\n  CI: %s", j.ID, display, r.styledCIStatus(j.CIStatus))
	}
	if j.State == "ASSESSED" {
		fmt.Fprintf(&b, "\n  Assessment: %s", r.verdict(j.Status))
	}
	if j.Binding != "MATCHED" {
		fmt.Fprintf(&b, " · Binding: %s", text(j.Binding))
	}
	b.WriteByte('\n')
	return b.String(), display != name
}

func (r Renderer) styledCIStatus(status string) string {
	kind := map[string]string{"running": "active", "success": "complete", "failed": "error"}[status]
	return r.paint(ciStatus(status), kind)
}

func ciStatus(s string) string {
	known := map[string]string{"created": "Created", "pending": "Pending", "running": "Running", "manual": "Manual", "preparing": "Preparing", "waiting_for_resource": "Waiting for resource", "scheduled": "Scheduled", "success": "Success", "failed": "Failed", "canceled": "Canceled", "canceling": "Canceling", "skipped": "Skipped"}
	if value, ok := known[s]; ok {
		return value
	}
	if s == "" {
		return "Unavailable"
	}
	return "Unknown (reported: " + text(s) + ")"
}

func countdown(d time.Duration) string {
	seconds := max(0, int(d.Seconds()))
	return fmt.Sprintf("%02d:%02d:%02d", seconds/3600, seconds/60%60, seconds%60)
}

func alertValue(a presentation.Alert) string {
	value := text(a.Value)
	if a.Port != 0 {
		value = fmt.Sprintf("%s:%d", value, a.Port)
	}
	return value
}

func summaryCheckpoints(p monitor.ProvisionalSummary) presentation.Checkpoints {
	var enabled *bool
	if p.Enabled {
		value := true
		enabled = &value
	}
	return presentation.Checkpoints{Enabled: enabled, Requested: p.Requested, Completed: p.Completed, Coalesced: p.Coalesced, Skipped: p.Skipped, Failed: p.Failed, Omitted: p.Omitted, Codes: p.Codes, Capture: p.Capture}
}

func (r Renderer) checkpoints(b *strings.Builder, c presentation.Checkpoints) {
	b.WriteString("\n" + r.bold("Early evaluation") + "\n")
	enabled := c.Enabled != nil && *c.Enabled
	if c.Enabled == nil {
		b.WriteString("Early evaluation availability is not established.\n")
	} else if !*c.Enabled {
		b.WriteString("Early evaluation disabled.\n")
	}
	if enabled || c.Completed > 0 || c.Skipped > 0 || c.Failed > 0 {
		fmt.Fprintf(b, "%d completed · %d skipped · %d failed\n", c.Completed, c.Skipped, c.Failed)
	}
	if c.Failed > 0 {
		b.WriteString(r.paint("Early evaluation has reported failures.\n", "error"))
	} else if enabled && c.Completed == 0 {
		b.WriteString("No completed early evaluation yet.\n")
	}
	if c.Omitted > 0 {
		fmt.Fprintf(b, "%d %s omitted from early evaluation.\n", c.Omitted, plural(c.Omitted, "finding"))
	}
	if checkpointPublicationLimited(c) {
		fmt.Fprintf(b, "Capture checkpoint publication limited: failed=%d, exhausted=%t.\n", c.Capture.Failed, c.Capture.Exhausted)
	}
	checkpointDetails(b, c.Codes)
}

func checkpointPublicationLimited(c presentation.Checkpoints) bool {
	return c.Capture != nil && (c.Capture.Failed > 0 || c.Capture.Exhausted)
}

func canReportNoAlerts(c presentation.Checkpoints) bool {
	return c.Enabled != nil && *c.Enabled && c.Completed > 0 && c.Failed == 0 && c.Omitted == 0 && !checkpointPublicationLimited(c)
}

func (r Renderer) checkpointAlerts(b *strings.Builder, c presentation.Checkpoints, alerts int, live bool) {
	switch {
	case alerts > 0:
		fmt.Fprintf(b, "%s  %s\n", r.paint(fmt.Sprintf("Early alerts · %d", alerts), "error"), r.paint("Provisional", "warning"))
	case live && canReportNoAlerts(c):
		b.WriteString("No provisional alerts reported.\n")
	case c.Enabled != nil && *c.Enabled || c.Completed > 0 || c.Failed > 0:
		b.WriteString("0 provisional alerts\n")
	}
}

func checkpointDetails(b *strings.Builder, values []string) {
	skipLabels := map[string]string{
		"UNCHANGED":                        "No new checkpoint or job metadata to evaluate.",
		"INSUFFICIENT_CHECKPOINT_DEADLINE": "Insufficient time for safe evaluation and terminal acknowledgement.",
		"NOT_READY":                        "Checkpoint evaluation was not ready.",
		"NO_TARGETS":                       "No eligible targets were available for checkpoint evaluation.",
		"BUDGET_EXHAUSTED":                 "Checkpoint evaluation budget exhausted.",
		"METADATA_BUDGET_EXHAUSTED":        "Checkpoint metadata budget exhausted.",
		"OPERATION_BUDGET_EXHAUSTED":       "Operation budget exhausted.",
		"CHECKPOINT_SKIPPED":               "Checkpoint evaluation was skipped; no specific reason was retained.",
	}
	var skipped strings.Builder
	var other []string
	for _, code := range values[:min(len(values), 16)] {
		if label, ok := skipLabels[code]; ok {
			skipped.WriteString(label + "\n")
		} else {
			other = append(other, code)
		}
	}
	if skipped.Len() > 0 {
		b.WriteString("\nSkipped work\n" + skipped.String())
	}
	if len(other) > 0 {
		fmt.Fprintf(b, "\nEvaluation details\n%s\n", codes(other))
	}
	if n := len(values) - 16; n > 0 {
		fmt.Fprintf(b, "%d more stored codes; use --format json\n", n)
	}
}

func codes(values []string) string {
	safe := make([]string, 0, min(len(values), 16))
	for _, v := range values[:min(len(values), 16)] {
		safe = append(safe, reason(v))
	}
	if n := len(values) - len(safe); n > 0 {
		safe = append(safe, fmt.Sprintf("+ %d more stored codes; use --format json", n))
	}
	return strings.Join(safe, ", ")
}

// These labels describe existing producer/evaluator branches, not new verdicts.
// Retain the original code for diagnosis and unknown codes as a safe fallback.
func reason(code string) string {
	labels := map[string]string{
		"FETCH_FAILED":                       "Artifact acquisition failed",
		"WORKER_FAILED":                      "Artifact processing failed",
		"FINALIZER_FAILED":                   "Artifact finalization failed",
		"RUNTIME_FAILED":                     "Runtime processing failed",
		"RESOURCE_EXHAUSTED":                 "Resource budget exhausted",
		"DISCOVERY_FAILED":                   "CI discovery failed",
		"JOB_NOT_TERMINAL":                   "CI job did not reach a terminal state",
		"UNRESOLVED_RUNNER":                  "Runner binding unresolved",
		"RUNNER_BINDING_RESOLVED":            "Runner binding resolved",
		"STATIC_OUT_OF_SCOPE":                "Static evaluation not applicable",
		"RUNTIME_RULE_VIOLATED":              "Observed runtime event violates this rule",
		"UNRESOLVED_RUNTIME_CANDIDATE":       "Attribution unresolved for a rule-relevant runtime candidate",
		"PROCESS_LINKAGE_UNAVAILABLE":        "Process linkage unavailable",
		"RUNTIME_OBSERVATION_UNAVAILABLE":    "Adequate job runtime observation unavailable",
		"SENSOR_FAMILY_UNAVAILABLE":          "Required runtime event family unavailable",
		"SUBJECT_DIGEST_MISMATCH":            "Artifact bytes differ from the claimed digest",
		"REQUIRED_PROVENANCE_MISSING":        "Required provenance missing",
		"REQUIRED_ARTIFACT_SELECTOR_MISSING": "Required artifact selection missing",
		"SUPPORTED_PROFILE_INCOMPLETE":       "Supported provenance profile incomplete",
		"CHECKPOINT_FAILED":                  "Checkpoint evaluation failed",
		"INVALID_CHECKPOINT_RESULT":          "Checkpoint evaluation result failed validation",
		"UNRESOLVED_SCOPE":                   "Execution scope unresolved",
		"AMBIGUOUS_SCOPE":                    "Execution scope ambiguous",
		"TRUNCATED_RECORD":                   "Observation record truncated",
		"SCOPE_METADATA_UNAVAILABLE":         "Execution scope metadata unavailable",
		"OBSERVATION_INTERRUPTED":            "Observation interrupted",
	}
	if label, ok := labels[code]; ok {
		return label + " (" + code + ")"
	}
	return text(code)
}
