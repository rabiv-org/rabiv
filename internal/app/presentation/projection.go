package presentation

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

// Accumulator owns only bounded display state. Core counters are applied before
// coalescing; the publisher copies values under the lock and does I/O outside it.
type Accumulator struct {
	mu       sync.Mutex
	state    Snapshot
	rows     map[string]Job
	order    []string
	seen     map[string]bool
	alerts   map[string]bool
	rowBytes int
	maxJobs  int
	changed  chan struct{}
}

func NewAccumulator(maxJobs int) *Accumulator {
	return &Accumulator{state: Snapshot{Version: Version, Origin: "published", Phase: "STARTING", Jobs: Jobs{Rows: []Job{}}, Alerts: Alerts{Recent: []Alert{}}}, rows: map[string]Job{}, seen: map[string]bool{}, alerts: map[string]bool{}, rowBytes: 2, maxJobs: min(max(maxJobs, 1), 1024), changed: make(chan struct{}, 1)}
}

func (a *Accumulator) Changed() <-chan struct{} { return a.changed }

func (a *Accumulator) Observe(o monitor.Observation) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !ValidSession(o.SessionID) || a.state.SessionID != "" && a.state.SessionID != o.SessionID {
		return
	}
	a.state.SessionID = o.SessionID
	if o.Phase != "" {
		a.state.Phase = o.Phase
	}
	if o.NominalStart != nil && o.NominalEnd != nil {
		start, end, duration := o.NominalStart.UTC(), o.NominalEnd.UTC(), o.DurationSeconds
		a.state.Capture = &Capture{NominalStart: &start, NominalEnd: &end, DurationSeconds: &duration, Outcome: "PENDING"}
	}
	if a.state.Capture != nil {
		if o.Ready != nil {
			ready := *o.Ready
			a.state.Capture.Ready = &ready
		}
		if o.CaptureOutcome != "" {
			a.state.Capture.Outcome = o.CaptureOutcome
		}
	}
	if o.Job != nil {
		a.updateJob(*o.Job)
	}
	if o.DiscoveryIncomplete != nil {
		a.state.DiscoveryIncomplete = *o.DiscoveryIncomplete
	}
	if o.Checkpoints != nil {
		a.checkpoints(*o.Checkpoints, o.Ready != nil)
	}
	if o.Alert != nil {
		a.alert(*o.Alert)
	}
	a.signal()
}

func (a *Accumulator) signal() {
	select {
	case a.changed <- struct{}{}:
	default:
	}
}

func (a *Accumulator) updateJob(o monitor.ObservedJob) {
	if !ValidJobID(o.ID) {
		a.note("JOB_DISPLAY_UNAVAILABLE")
		return
	}
	if !a.seen[o.ID] {
		if len(a.seen) >= a.maxJobs {
			a.note("JOB_DISPLAY_UNAVAILABLE")
			return
		}
		a.seen[strings.Clone(o.ID)] = true
		a.order = append(a.order, strings.Clone(o.ID))
		a.state.Jobs.Admitted++
	} else if _, exists := a.rows[o.ID]; !exists {
		return
	}
	old := a.rows[o.ID]
	row := old
	row.ID = strings.Clone(o.ID)
	if o.Name != "" {
		row.Name, row.Truncated = SafeText(o.Name, 64)
	}
	if o.CIStatus != "" {
		var cut bool
		row.CIStatus, cut = SafeText(o.CIStatus, 32)
		row.Truncated = row.Truncated || cut
	}
	var bindingCut bool
	row.Binding, bindingCut = SafeText(o.Binding, 32)
	row.Truncated = row.Truncated || bindingCut
	row.State, row.Status = o.State, verify.Status(o.Status)
	if o.Report != nil {
		ref := *o.Report
		row.Report = &ref
	}
	previous := 0
	if old.ID != "" {
		previous = rowBound(old)
	}
	cost := rowBound(row)
	if cost > MaxRowBytes || cost > MaxRowsBytes-(a.rowBytes-previous) {
		a.rowBytes -= previous
		delete(a.rows, o.ID)
		a.note("JOB_ROWS_OMITTED")
		return
	}
	a.rowBytes += cost - previous
	a.rows[row.ID] = row
}

// Fixed overhead includes all keys, enums, punctuation and a maximal reference.
// Job IDs are decimal ASCII. Display strings use a conservative six bytes per
// input byte, covering encoding/json HTML/control escaping and UTF-8 replacement.
func rowBound(row Job) int {
	return 512 + len(row.ID) + 6*(len(row.Name)+len(row.CIStatus)+len(row.Binding))
}

func (a *Accumulator) checkpoints(p monitor.ProvisionalSummary, enabledKnown bool) {
	old := a.state.Checkpoints.Enabled
	if enabledKnown {
		v := p.Enabled
		old = &v
	}
	c := Checkpoints{Enabled: old, Requested: p.Requested, Completed: p.Completed, Coalesced: p.Coalesced, Skipped: p.Skipped, Failed: p.Failed, Omitted: p.Omitted, Codes: slices.Clone(p.Codes)}
	if p.Capture != nil {
		value := *p.Capture
		c.Capture = &value
	}
	a.state.Checkpoints = c
	a.state.Alerts.Total = p.Alerts
}

func (a *Accumulator) alert(o monitor.ObservedAlert) {
	if artifact.ValidateID(o.ID) != nil || !ValidJobID(o.JobID) || artifact.ValidateID(o.RuleID) != nil || len(o.RuleType) > 64 || len(o.Kind) > 32 || o.Total < 0 || o.Total > verify.MaxCheckpointAlerts {
		a.note("ALERT_DISPLAY_UNAVAILABLE")
		return
	}
	a.state.Alerts.Total = o.Total
	if a.alerts[o.ID] || len(a.alerts) >= verify.MaxCheckpointAlerts {
		return
	}
	a.alerts[strings.Clone(o.ID)] = true
	value, cut := SafeText(o.Value, 256)
	row := Alert{ID: strings.Clone(o.ID), JobID: strings.Clone(o.JobID), RuleID: strings.Clone(o.RuleID), RuleType: strings.Clone(o.RuleType), Kind: strings.Clone(o.Kind), Value: value, Port: o.Port, At: o.At, Truncated: cut}
	a.state.Alerts.Recent = append(a.state.Alerts.Recent, row)
	if len(a.state.Alerts.Recent) > MaxRecentAlerts {
		a.state.Alerts.Recent = slices.Clone(a.state.Alerts.Recent[1:])
	}
}

func (a *Accumulator) note(code string) {
	if len(a.state.Limits.Codes) < 16 && !slices.Contains(a.state.Limits.Codes, code) {
		a.state.Limits.Codes = append(a.state.Limits.Codes, code)
	}
}

func (a *Accumulator) Complete(s monitor.Summary, ref artifact.ObjectReference, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.SessionID == "" || s.SessionID != a.state.SessionID {
		return
	}
	for _, row := range s.Jobs {
		a.updateJob(monitor.ObservedJob{ID: row.JobID, Binding: row.Binding, State: row.State, Status: string(row.Status), Report: row.Report})
	}
	a.state.Phase = "TERMINAL"
	a.state.DiscoveryIncomplete = s.DiscoveryIncomplete
	a.checkpoints(s.Provisional, false)
	result, complete := "COMPLETED", s.Complete()
	if err != nil {
		result = "FAILED"
		if ref.ID != "" && errors.Is(err, monitor.ErrSession) {
			result = "INCOMPLETE"
		}
	}
	a.state.Terminal = &Terminal{OperationResult: &result, Complete: &complete, SummaryBinding: "unavailable"}
	if ref.Validate() == nil {
		value := ref
		a.state.Terminal.SummaryRef = &value
		a.state.Terminal.SummaryBinding = "pinned_reference"
	}
	a.signal()
}

func (a *Accumulator) Freeze() Snapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.state
	s.Jobs.Rows = make([]Job, 0, len(a.rows))
	s.Limits.DisplayTruncated = 0
	for _, id := range a.order {
		if row, ok := a.rows[id]; ok {
			s.Jobs.Rows = append(s.Jobs.Rows, row)
			if row.Truncated {
				s.Limits.DisplayTruncated++
			}
		}
	}
	s.Jobs.Omitted = s.Jobs.Admitted - len(s.Jobs.Rows)
	s.Alerts.Recent = slices.Clone(s.Alerts.Recent)
	s.Alerts.DetailsOmitted = s.Alerts.Total - len(s.Alerts.Recent)
	for _, alert := range s.Alerts.Recent {
		if alert.Truncated {
			s.Limits.DisplayTruncated++
		}
	}
	s.Checkpoints.Codes, s.Limits.Codes = slices.Clone(s.Checkpoints.Codes), slices.Clone(s.Limits.Codes)
	if s.Capture != nil {
		value := *s.Capture
		s.Capture = &value
	}
	return s
}

func Recovered(s monitor.Summary, identity Identity, expected *artifact.ObjectReference) Snapshot {
	a := NewAccumulator(1024)
	a.state.SessionID = s.SessionID
	for _, row := range s.Jobs {
		a.updateJob(monitor.ObservedJob{ID: row.JobID, Binding: row.Binding, State: row.State, Status: string(row.Status), Report: row.Report})
	}
	a.Complete(s, artifact.ObjectReference{}, nil)
	result := a.Freeze()
	result.Identity, result.Origin = identity, "committed_summary"
	if s.Provisional.Enabled {
		enabled := true
		result.Checkpoints.Enabled = &enabled
	}
	result.Terminal.OperationResult = nil
	result.Terminal.SummaryBinding = "protected_storage"
	if expected != nil {
		value := *expected
		result.Terminal.SummaryRef = &value
		result.Terminal.SummaryBinding = "pinned_reference"
	}
	return result
}

func (s Snapshot) CaptureRemaining(now time.Time) time.Duration {
	if s.Capture == nil || s.Capture.NominalEnd == nil {
		return 0
	}
	return max(0, s.Capture.NominalEnd.Sub(now))
}
