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
	colors := map[string]string{"active": "#286bb0", "warning": "#a66912", "error": "#c43e49", "complete": "#27844b"}
	if r.Dark {
		colors = map[string]string{"active": "#75b4f2", "warning": "#e7b454", "error": "#f78086", "complete": "#78cf98"}
	}
	if color, ok := colors[kind]; ok {
		return lipgloss.NewStyle().Foreground(lipgloss.Color(color)).Render(s)
	}
	return s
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
	var b strings.Builder
	completion := r.paint("Incomplete", "warning")
	if s.Complete() {
		completion = r.paint("Completed", "complete")
	}
	fmt.Fprintf(&b, "Session summary — %s\n%s\n%s · %s elapsed\n\n", completion, s.SessionID, s.StartedAt.UTC().Format("02 Jan 2006, 15:04:05 UTC"), s.FinishedAt.Sub(s.StartedAt).Round(time.Second))
	stats := presentation.Brief(s)
	fmt.Fprintf(&b, "%d of %d assessed · %d violations\n\n", stats.Assessed, stats.Admitted, stats.Violations)
	for _, row := range s.Jobs[:min(len(s.Jobs), r.rowLimit())] {
		status := "Not assessed"
		if row.State == "ASSESSED" {
			status = r.verdict(row.Status)
		}
		fmt.Fprintf(&b, "%s  %s\n", row.JobID, status)
		if len(row.Codes) > 0 {
			fmt.Fprintf(&b, "  %s\n", codes(row.Codes))
		}
	}
	if extra := len(s.Jobs) - r.rowLimit(); extra > 0 {
		fmt.Fprintf(&b, "+ %d more jobs; use --format json for the complete stored summary\n", extra)
	}
	if len(s.Jobs) == 0 {
		b.WriteString("No jobs admitted. This is not a complete session.\n")
	}
	if s.DiscoveryIncomplete {
		b.WriteString(r.paint("Discovery incomplete; admitted jobs are not all CI jobs.\n", "warning"))
	}
	if s.Interrupted {
		b.WriteString(r.paint("Monitoring was interrupted.\n", "warning"))
	}
	if s.ExcludedObservations > 0 {
		fmt.Fprintf(&b, "%d excluded discovery observations (not unique jobs).\n", s.ExcludedObservations)
	}
	if s.ExcludedTruncated {
		b.WriteString("Excluded discovery details were truncated.\n")
	}
	if len(s.Codes) > 0 {
		fmt.Fprintf(&b, "Session issues: %s\n", codes(s.Codes))
	}
	r.checkpoints(&b, summaryCheckpoints(s.Provisional), s.Provisional.Alerts)
	fmt.Fprintf(&b, "\nInspect a job: rabiv report show --session %s --job ID\n", s.SessionID)
	return b.String()
}

func (r Renderer) History(h presentation.History) string {
	var b strings.Builder
	b.WriteString("Monitoring sessions\n\n")
	for _, s := range h.Sessions {
		state := "Incomplete"
		if s.Complete {
			state = "Completed"
		}
		fmt.Fprintf(&b, "%s  %s\n  %d/%d assessed · %d violations · %s\n", s.StartedAt.UTC().Format("02 Jan 2006 15:04:05 UTC"), s.SessionID, s.Assessed, s.Admitted, s.Violations, state)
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
	b.WriteString("\nOpen a session: rabiv report show --session ID\n")
	return b.String()
}

func (r Renderer) Live(s presentation.Snapshot, remaining time.Duration, spin string) string {
	var b strings.Builder
	phase, kind := liveHeading(s, remaining)
	if spin != "" && s.Phase != "CAPTURING" {
		phase = spin + " " + phase
	}
	b.WriteString(r.paint(phase, kind) + "\n")
	r.capturePanel(&b, s, remaining)
	r.jobPanel(&b, s)
	r.checkpoints(&b, s.Checkpoints, s.Alerts.Total)
	for _, a := range s.Alerts.Recent {
		fmt.Fprintf(&b, "  Provisional · Job %s · %s (%s)\n    %s · %s · %s\n", a.JobID, text(a.RuleID), text(a.RuleType), text(a.Kind), alertValue(a), a.At.UTC().Format("15:04:05.000 UTC"))
	}
	if s.Alerts.DetailsOmitted > 0 {
		fmt.Fprintf(&b, "%d earlier alert summaries not displayed\n", s.Alerts.DetailsOmitted)
	}
	if s.Limits.DisplayTruncated > 0 {
		fmt.Fprintf(&b, "%d display entries shortened\n", s.Limits.DisplayTruncated)
	}
	if len(s.Limits.Codes) > 0 {
		fmt.Fprintf(&b, "Live data limitations: %s\n", codes(s.Limits.Codes))
	}
	b.WriteString("\nCtrl+C to detach\n")
	return b.String()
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

func (r Renderer) capturePanel(b *strings.Builder, s presentation.Snapshot, remaining time.Duration) {
	if s.Capture != nil {
		if s.Phase == "CAPTURING" && s.Capture.Outcome == "PENDING" {
			fmt.Fprintf(b, "Estimated time remaining  %s\n", countdown(remaining))
			bar := progress.New(progress.WithWidth(min(60, max(8, r.Width-2))), progress.WithoutPercentage())
			fraction := 1 - remaining.Seconds()/float64(*s.Capture.DurationSeconds)
			view := bar.ViewAs(max(0, min(1, fraction)))
			if !r.Color {
				view = ansi.Strip(view)
			}
			b.WriteString(view + "\n")
			if remaining <= 0 {
				b.WriteString("Waiting for capture completion acknowledgement.\n")
			}
		}
		if s.Phase != "CAPTURING" && s.Capture.Outcome == "SUCCEEDED" {
			b.WriteString(r.paint("Capture completed\n", "complete"))
		}
		if s.Phase != "CAPTURING" && s.Capture.Outcome != "SUCCEEDED" && s.Capture.Outcome != "PENDING" {
			b.WriteString(r.paint("Capture did not complete successfully; independent processing may continue.\n", "warning"))
		}
	}
	if s.Phase == "STARTING" {
		b.WriteString("Waiting for capture readiness.\n")
	}
	if s.Jobs.Admitted == 0 && s.Capture != nil && s.Capture.Ready != nil && *s.Capture.Ready {
		b.WriteString("Capture ready. Start the intended CI jobs now.\n")
	}
}

func (r Renderer) jobPanel(b *strings.Builder, s presentation.Snapshot) {
	fmt.Fprintf(b, "\n%d jobs admitted\n", s.Jobs.Admitted)
	limit := min(len(s.Jobs.Rows), r.rowLimit())
	for _, j := range s.Jobs.Rows[:limit] {
		name := text(j.Name)
		space := max(8, r.Width-ansi.StringWidth(j.ID)-2)
		if r.Width > 0 && r.Width < 60 {
			fmt.Fprintf(b, "%s\n  %s\n  CI: %s", j.ID, ansi.Truncate(name, max(8, r.Width-2), "…"), ciStatus(j.CIStatus))
		} else {
			fmt.Fprintf(b, "%s  %s\n  CI: %s", j.ID, ansi.Truncate(name, space, "…"), ciStatus(j.CIStatus))
		}
		if j.State == "ASSESSED" {
			fmt.Fprintf(b, " · %s", r.verdict(j.Status))
		}
		if j.Binding != "MATCHED" {
			fmt.Fprintf(b, " · Binding: %s", text(j.Binding))
		}
		b.WriteByte('\n')
	}
	if hidden := len(s.Jobs.Rows) - limit; hidden > 0 {
		fmt.Fprintf(b, "+ %d more display rows\n", hidden)
	}
	if s.Jobs.Omitted > 0 {
		fmt.Fprintf(b, "%d job rows omitted from live projection\n", s.Jobs.Omitted)
	}
	if s.DiscoveryIncomplete {
		b.WriteString("Discovery incomplete; admitted count does not cover all CI jobs.\n")
	}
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

func (r Renderer) checkpoints(b *strings.Builder, c presentation.Checkpoints, alerts int) {
	if c.Enabled == nil {
		b.WriteString("Early evaluation not established.\n")
	} else if !*c.Enabled {
		b.WriteString("Early evaluation disabled.\n")
	}
	if alerts > 0 {
		fmt.Fprintf(b, "%d provisional early alerts\n", alerts)
	}
	if c.Failed > 0 || c.Skipped > 0 || c.Omitted > 0 {
		fmt.Fprintf(b, "Early evaluation limited: %d failed, %d skipped, %d omitted findings.\n", c.Failed, c.Skipped, c.Omitted)
	}
	if c.Capture != nil && (c.Capture.Failed > 0 || c.Capture.Exhausted) {
		fmt.Fprintf(b, "Capture checkpoint publication limited: failed=%d, exhausted=%t.\n", c.Capture.Failed, c.Capture.Exhausted)
	}
	if len(c.Codes) > 0 {
		fmt.Fprintf(b, "Early evaluation: %s\n", codes(c.Codes))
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
	}
	if label, ok := labels[code]; ok {
		return label + " (" + code + ")"
	}
	return text(code)
}
