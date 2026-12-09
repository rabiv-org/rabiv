package verify

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/rabiv-org/rabiv/internal/app/correlate"

	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

type AlertReconciliation struct {
	AlertID         string                    `json:"alert_id"`
	State           string                    `json:"state"`
	CheckpointRef   artifact.ObjectReference  `json:"checkpoint_ref"`
	FinalRuntimeRef *artifact.ObjectReference `json:"final_runtime_ref,omitempty"`
	EventIndex      *int                      `json:"event_index,omitempty"`
	ScopeID         string                    `json:"scope_id,omitempty"`
	Code            string                    `json:"code"`
}

func (r AlertReconciliation) Validate() error {
	if !checkpointIDs(r.AlertID, r.Code) || r.CheckpointRef.Validate() != nil || !slices.Contains([]string{"CONFIRMED", "CORRECTED", "WITHDRAWN", "UNRESOLVED"}, r.State) {
		return ErrCheckpoint
	}
	if r.FinalRuntimeRef != nil && r.FinalRuntimeRef.Validate() != nil || r.EventIndex != nil && (*r.EventIndex < 0 || *r.EventIndex >= MaxCheckpointRecords) || r.ScopeID != "" && !checkpointIDs(r.ScopeID) {
		return ErrCheckpoint
	}
	if r.State != "UNRESOLVED" && (r.FinalRuntimeRef == nil || r.EventIndex == nil || r.ScopeID == "") {
		return ErrCheckpoint
	}
	return nil
}

func validateAlertLedger(alerts []RuntimeAlert, q Request, pinned policy.Pinned) error {
	if len(alerts) > MaxCheckpointAlerts {
		return ErrCheckpoint
	}
	bytes := 2
	seen := map[string]bool{}
	for _, a := range alerts {
		if validateAlert(a) != nil || seen[a.ID] || a.SessionID != q.SessionID || a.Build != q.Build.Identity || a.HostID != q.HostID || a.BootID != q.BootID || a.PolicyDigest != pinned.Reference().Digest {
			return ErrCheckpoint
		}
		b, err := json.Marshal(a)
		if err != nil || len(b)+1 > MaxCheckpointAlertBytes-bytes {
			return ErrCheckpoint
		}
		bytes += len(b) + 1
		seen[a.ID] = true
	}
	return nil
}

// Reconciliation uses the full validated runtime rows rather than the bounded
// displayed Findings. Missing final evidence never withdraws a provisional alert.
func reconcileRuntimeAlerts(ctx context.Context, f runtimeFacts, q Request, pinned policy.Pinned) []AlertReconciliation {
	if len(q.CheckpointAlerts) == 0 {
		return nil
	}
	view := alertReconciler{facts: f, request: q, eligible: map[int]bool{}, scopes: map[string]build.Identity{}, rules: map[string]policy.Rule{}}
	for _, observation := range f.events {
		view.eligible[observation.index] = true
	}
	for _, scope := range f.allScopes {
		view.scopes[scope.Execution.ScopeID] = scope.Build
	}
	for _, rule := range pinned.Document().Rules {
		view.rules[rule.ID] = rule
	}
	results := make([]AlertReconciliation, 0, len(q.CheckpointAlerts))
	for _, alert := range q.CheckpointAlerts {
		results = append(results, view.reconcile(ctx, alert))
	}
	return results
}

type alertReconciler struct {
	facts    runtimeFacts
	request  Request
	eligible map[int]bool
	scopes   map[string]build.Identity
	rules    map[string]policy.Rule
}

func (v alertReconciler) reconcile(ctx context.Context, a RuntimeAlert) AlertReconciliation {
	f := v.facts
	r := AlertReconciliation{AlertID: a.ID, State: "UNRESOLVED", CheckpointRef: a.CaptureRef, Code: "FINAL_RUNTIME_UNAVAILABLE", FinalRuntimeRef: f.summary.Object}
	if f.prefixMismatch {
		r.Code = "CHECKPOINT_EVENT_PREFIX_MISMATCH"
		return r
	}
	if ctx.Err() != nil || !f.available || a.EventIndex >= len(f.allEvents) {
		return r
	}
	row := f.allEvents[a.EventIndex]
	if eventDigest(row.Event) != a.EventDigest {
		r.Code = "FINAL_SOURCE_EVENT_MISMATCH"
		return r
	}
	r.Code = "FINAL_ATTRIBUTION_UNRESOLVED"
	if row.Resolution != "MATCHED" {
		return r
	}
	index := a.EventIndex
	r.EventIndex, r.ScopeID = &index, row.ScopeID
	if job, known := v.scopes[row.ScopeID]; known && job != a.Build {
		r.State, r.Code = "CORRECTED", "FINAL_JOB_ATTRIBUTION_CHANGED"
		return r
	}
	if v.eligible[a.EventIndex] {
		return v.reconcileEligible(a, row, r)
	}
	if v.request.JobWindow != nil && outsideWindow(row.Event.At, v.request.JobWindow) {
		r.State, r.Code = "WITHDRAWN", "OUTSIDE_ACTUAL_FINAL_JOB_WINDOW"
	}
	return r
}

func (v alertReconciler) reconcileEligible(a RuntimeAlert, row correlate.AttributedEvent, r AlertReconciliation) AlertReconciliation {
	rule := v.rules[a.RuleID]
	matches, usable, _ := runtimeMatch(rule, row.Event)
	if rule.Type == policy.ProcessAllow || rule.Type == policy.TCPAllow {
		matches = !matches
	}
	switch {
	case usable && matches:
		r.State, r.Code = "CONFIRMED", "FINAL_RUNTIME_RULE_VIOLATED"
		if row.ScopeID != a.ScopeID {
			r.State, r.Code = "CORRECTED", "FINAL_SCOPE_ATTRIBUTION_CHANGED"
		}
	case usable:
		r.State, r.Code = "WITHDRAWN", "FINAL_RUNTIME_RULE_NOT_VIOLATED"
	}
	return r
}
