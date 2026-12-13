package terminal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/app/verify"
)

func alertFixture() presentation.Snapshot {
	s := liveFixture()
	enabled := true
	s.Jobs.Admitted = 2
	s.Jobs.Rows = []presentation.Job{
		{ID: "18517103464", Name: "normal", CIStatus: "running", Binding: "MATCHED", State: "ADMITTED"},
		{ID: "18517103465", Name: "runtime", CIStatus: "success", Binding: "MATCHED", State: "ADMITTED"},
	}
	s.DiscoveryIncomplete = true
	s.Checkpoints = presentation.Checkpoints{Enabled: &enabled, Completed: 11, Skipped: 24, Failed: 1, Omitted: 2, Codes: []string{"UNCHANGED", "INSUFFICIENT_CHECKPOINT_DEADLINE", "CHECKPOINT_FAILED"}, Capture: &collect.CheckpointStats{Attempts: 2, Committed: 1, Failed: 1, Exhausted: true}}
	s.Alerts = presentation.Alerts{Total: 3, DetailsOmitted: 1, Recent: []presentation.Alert{
		{ID: "alert-one", JobID: "18517103465", RuleID: "deny-tools", RuleType: "process.deny", Kind: "PROCESS_EXEC", Value: "/usr/bin/nmap"},
		{ID: "alert-two", JobID: "18517103465", RuleID: "deny-write", RuleType: "file.write_intent.deny", Kind: "FILE_WRITE_INTENT", Value: "/tmp/protected"},
	}}
	return s
}

func TestR01SemanticColorsAndTextParity(t *testing.T) {
	for _, dark := range []bool{false, true} {
		r := Renderer{Color: true, Dark: dark, Width: 100}
		blue, green, red, amber := "40;107;176", "39;132;75", "196;62;73", "166;105;18"
		if dark {
			blue, green, red, amber = "117;180;242", "120;207;152", "247;128;134", "231;180;84"
		}
		s := alertFixture()
		s.Jobs.Admitted = 3
		s.Jobs.Rows = append(s.Jobs.Rows, presentation.Job{ID: "18517103466", Name: "failed", CIStatus: "failed", Binding: "MATCHED", State: "ASSESSED", Status: verify.NoViolationObserved})
		styled := r.Live(s, time.Minute, "")
		for _, pair := range [][2]string{{"Running", blue}, {"Success", green}, {"Failed", red}, {"Early alerts · 3", red}, {"Provisional", amber}} {
			if !strings.Contains(styled, "\x1b[38;2;"+pair[1]+"m"+pair[0]+"\x1b[m") {
				t.Errorf("dark=%t: semantic color missing for %s", dark, pair[0])
			}
		}
		if r.verdict(verify.NoViolationObserved) != "No violation observed" || !strings.Contains(styled, "Assessment: No violation observed") {
			t.Error("neutral assessment acquired CI styling")
		}
		r.Color = false
		plain := r.Live(s, time.Minute, "")
		if ansi.Strip(styled) != plain || strings.Contains(plain, "\x1b") {
			clean := ansi.Strip(styled)
			difference := -1
			for i := 0; i < min(len(clean), len(plain)); i++ {
				if clean[i] != plain[i] {
					difference = i
					break
				}
			}
			t.Errorf("color changes textual information: first difference %d, lengths %d/%d", difference, len(clean), len(plain))
		}
		var redirected bytes.Buffer
		if err := (&streamDisplay{}).write(&redirected, r, presentation.Update{State: "live", Snapshot: &s, Remaining: time.Minute}, false); err != nil || redirected.String() != plain {
			t.Error("redirected styled output changes information", err)
		}
	}
}

func TestR01JobDetailCIStatusHasIndependentColor(t *testing.T) {
	r := Renderer{Width: 100, Color: true}
	for _, pair := range [][2]string{{"running", "40;107;176"}, {"success", "39;132;75"}, {"failed", "196;62;73"}} {
		job := structJob()
		job.Status, job.Build.PipelineID = pair[0], "3102"
		report := monitor.JobReport{Job: job, Status: verify.NoViolationObserved, Assessment: verify.Assessment{Status: verify.NoViolationObserved}}
		styled := r.Job(report)
		if !strings.Contains(styled, "\x1b[38;2;"+pair[1]+"m"+ciStatus(pair[0])+"\x1b[m") || !strings.Contains(styled, "\nNo violation observed\n") {
			t.Error("CI styling missing or conflated with assessment", pair[0])
		}
		plain := r
		plain.Color = false
		if ansi.Strip(styled) != plain.Job(report) {
			t.Error("job detail styling changed text", pair[0])
		}
	}
}

func TestR01ColorPreservesLogicalLines(t *testing.T) {
	r := Renderer{Color: true}
	for _, input := range []string{"failure\n", "long line\nshort\n", "\n"} {
		if ansi.Strip(r.paint(input, "error")) != input {
			t.Error("semantic styling adds or removes whitespace")
		}
	}
}

func TestR02AlertsAreOneContiguousSection(t *testing.T) {
	view := (Renderer{Width: 100}).Live(alertFixture(), time.Minute, "")
	start, end := strings.Index(view, "Early alerts · 3"), strings.Index(view, "1 earlier alert summaries not displayed")
	if start < 0 || end <= start {
		t.Fatal("missing alert heading or detail-omission notice")
	}
	section := view[start : end+len("1 earlier alert summaries not displayed")]
	for _, identity := range []string{"Provisional", "deny-tools", "deny-write", "18517103465", "/usr/bin/nmap"} {
		if !strings.Contains(section, identity) {
			t.Error("alert section lost identity/detail", identity)
		}
	}
	for _, diagnostic := range []string{"Early evaluation", "completed", "Skipped work", "Checkpoint evaluation failed", "publication limited", "findings omitted"} {
		if strings.Contains(section, diagnostic) {
			t.Error("evaluation diagnostic interleaves alerts", diagnostic)
		}
	}
	if strings.Count(view, "Early alerts · 3") != 1 || strings.Contains(view, "3 provisional alerts") {
		t.Error("alert count duplicated")
	}
}

func TestR03HistoryIncludesYearAtEveryWidth(t *testing.T) {
	h := presentation.History{Sessions: []presentation.SessionBrief{{SessionID: "s-aaaaaaaaaaaaaaaaaaaaaaaaaa", StartedAt: time.Date(2026, 12, 5, 6, 0, 0, 0, time.UTC), Assessed: 2, Admitted: 2}}}
	for _, width := range []int{32, 60, 80} {
		view := (Renderer{Width: width}).History(h)
		if !strings.Contains(view, "05 Dec 2026 06:00") || !strings.Contains(view, "\ns-aaaaaaaaaaaaaaaaaaaaaaaaaa\n") {
			t.Errorf("width=%d: year or full session identity missing", width)
		}
		if width >= 60 && !strings.Contains(view, "STARTED (UTC)") {
			t.Error("wide history lost UTC heading")
		}
	}
}

func TestR04ConstrainedHeightPreservesPriorityAndDisclosures(t *testing.T) {
	for _, size := range [][2]int{{60, 24}, {32, 20}} {
		t.Run(fmt.Sprintf("%dx%d", size[0], size[1]), func(t *testing.T) {
			s := alertFixture()
			s.Limits.Codes = []string{"DISPLAY_ENTRIES_LIMIT"}
			for _, colored := range []bool{false, true} {
				r := Renderer{Width: size[0], Height: size[1], Color: colored}
				view := ansi.Strip(r.Live(s, time.Minute, ""))
				lines := strings.Split(strings.TrimSuffix(view, "\n"), "\n")
				if len(lines) > size[1] {
					t.Errorf("color=%t: live renderer uses %d lines, budget %d", colored, len(lines), size[1])
				}
				for _, line := range lines {
					if ansi.StringWidth(line) > size[0] {
						t.Error("line exceeds terminal width")
					}
				}
				prose := strings.Join(strings.Fields(view), " ")
				for _, fact := range []string{"Capturing", "Estimated time remaining", "00:01:00", "Discovery incomplete", "Additional CI jobs may not have been discovered.", "Early alerts · 3", "Provisional", "Jobs · 2", "Early evaluation", "failed", "exhausted", "2 findings omitted"} {
					if !strings.Contains(prose, fact) {
						t.Error("height reduction lost required fact", fact)
					}
				}
				if strings.Count(view, "00:01:00") != 1 || strings.Contains(view, "Capture completed") {
					t.Error("height reduction changed capture semantics")
				}
				if !strings.Contains(prose, "DISPLAY_ENTRIES_LIMIT") && !strings.Contains(prose, "warning details omitted") {
					t.Error("material live warning silently hidden")
				}
				if !strings.Contains(prose, "deny-tools") && !strings.Contains(prose, "recent") {
					t.Error("hidden recent alert lacks omission disclosure")
				}
				if !strings.Contains(prose, "No new checkpoint or job metadata") && !strings.Contains(prose, "Evaluation details omitted") {
					t.Error("skipped explanations silently hidden")
				}
				start, end := strings.Index(view, "Early alerts · 3"), strings.Index(view, "Early evaluation")
				if start < 0 || end <= start || strings.Contains(view[start:end], "publication") || strings.Contains(view[start:end], "Skipped work") {
					t.Fatal("constrained layout lost alert section or interleaves evaluation diagnostics")
				}
				shown := 0
				for _, alert := range s.Alerts.Recent {
					if strings.Contains(view[start:end], alert.RuleID) {
						shown++
						if !strings.Contains(view[start:end], alert.JobID) {
							t.Error("alert identity truncated")
						}
					}
				}
				if hidden := len(s.Alerts.Recent) - shown; hidden > 0 && !strings.Contains(prose, fmt.Sprintf("1 earlier + %d recent omitted", hidden)) {
					t.Error("screen omission count does not match hidden recent summaries")
				}
				plain := r
				plain.Color = false
				if view != plain.Live(s, time.Minute, "") {
					t.Error("constrained style changes selected text or disclosures")
				}
			}
		})
	}
}

func TestR04ClockNoticeSharesTheLiveBudget(t *testing.T) {
	for _, size := range [][2]int{{60, 24}, {32, 20}} {
		s := alertFixture()
		s.Limits.Codes = []string{"DISPLAY_ENTRIES_LIMIT"}
		s.Limits.DisplayTruncated = 1
		s.Jobs.Admitted, s.Jobs.Omitted = 3, 1
		s.Jobs.Rows[0].Binding = "UNRESOLVED"
		before, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		m := watchModel{renderer: Renderer{Width: size[0], Height: size[1]}, now: now, deadline: now.Add(time.Minute), update: presentation.Update{State: "live", Snapshot: &s, Notice: "System clock changed; countdown remains an estimate"}}
		view := m.View().Content
		prose := strings.Join(strings.Fields(view), " ")
		if physicalLines(view) > size[1] || !strings.Contains(prose, "System clock changed; countdown remains an estimate") || !strings.Contains(prose, "00:01:00") || !strings.Contains(prose, "Early alerts · 3") {
			t.Errorf("%dx%d: model-level clock notice lost or exceeds budget", size[0], size[1])
		}
		// Pinned Bubble Tea uses StyledString.Height: newline count plus one,
		// including a terminal newline, and crops excess rows from the top.
		if strings.Count(view, "\n")+1 > size[1] {
			t.Errorf("%dx%d: Tea frame has an extra row and would crop capture state", size[0], size[1])
		}
		if !strings.Contains(prose, "Projection rows omitted: 1") && !strings.Contains(prose, "1 job rows omitted from live projection") {
			t.Error("projection omission lost")
		}
		after, err := json.Marshal(s)
		if err != nil || !bytes.Equal(before, after) {
			t.Error("height admission mutated source snapshot or counters", err)
		}
	}
}

func TestR04TooSmallViewDisclosesMissingDetails(t *testing.T) {
	r := Renderer{Width: 32, Height: 8}
	view := r.Live(alertFixture(), time.Minute, "")
	if physicalLines(view) > 8 || !strings.Contains(view, "omitted") || !strings.Contains(view, "00:01:00") {
		t.Error("small-window fallback silently clips or exceeds height")
	}
}
