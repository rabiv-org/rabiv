package verify

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"slices"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

func checkpointIDs(ids ...string) bool {
	for _, id := range ids {
		if artifact.ValidateID(id) != nil {
			return false
		}
	}
	return true
}

func checkpointReferences(capture, runtime artifact.ObjectReference, config, policy artifact.Digest) bool {
	return capture.Validate() == nil && runtime.Validate() == nil && config.Validate() == nil && policy.Validate() == nil
}

func checkpointClock(window evidence.ObservationWindow, recorded time.Time) bool {
	return window.Validate() == nil && build.ValidateTime(recorded) == nil && !recorded.Before(window.Until)
}

func (q RuntimeCheckpointRequest) validate(p policy.Pinned) error {
	if !p.Valid() || q.PolicyDigest != p.Reference().Digest || !checkpointReferences(q.CaptureRef, q.RuntimeRef, q.ConfigDigest, q.PolicyDigest) || !checkpointClock(q.Window, q.RecordedAt) {
		return ErrCheckpoint
	}
	if !checkpointIDs(q.SessionID, q.CheckpointID, q.HostID, q.BootID) || q.Sequence <= 0 || q.Sequence > MaxCheckpointCount || q.PreviousPrefix != nil && q.PreviousPrefix.validate() != nil {
		return ErrCheckpoint
	}
	if (Request{Roles: q.Roles, Sensors: q.Sensors}).validateScope() != nil {
		return ErrCheckpoint
	}
	jobs, err := validateCheckpointTargets(q.Targets)
	if err != nil {
		return err
	}
	return validateCheckpointLedger(q.PreviousAlerts, q, jobs)
}

func validateCheckpointTargets(targets []CheckpointTarget) (map[build.Identity]bool, error) {
	if len(targets) == 0 || len(targets) > 1024 {
		return nil, ErrCheckpoint
	}
	var budget correlate.TargetBudget
	identities, handles := map[build.Identity]bool{}, map[string]bool{}
	for _, target := range targets {
		if !checkpointIDs(target.Handle) || !slices.Contains([]string{"MATCHED", "UNRESOLVED_RUNNER", "EXCLUDED_RUNNER"}, target.Binding) || target.Job.Validate() != nil || budget.Add(target.Job.Build) != nil || identities[target.Job.Build.Identity] || handles[target.Handle] {
			return nil, ErrCheckpoint
		}
		identities[target.Job.Build.Identity], handles[target.Handle] = true, true
	}
	return identities, nil
}

func validateCheckpointLedger(alerts []RuntimeAlert, q RuntimeCheckpointRequest, jobs map[build.Identity]bool) error {
	if len(alerts) > MaxCheckpointAlerts {
		return ErrCheckpoint
	}
	used := 2
	seen := make(map[string]bool, len(alerts))
	for _, a := range alerts {
		if validateAlert(a) != nil || seen[a.ID] || !jobs[a.Build] || a.SessionID != q.SessionID || a.PolicyDigest != q.PolicyDigest || a.ConfigDigest != q.ConfigDigest || a.HostID != q.HostID || a.BootID != q.BootID {
			return ErrCheckpoint
		}
		b, err := json.Marshal(a)
		if err != nil || len(b)+1 > MaxCheckpointAlertBytes-used {
			return ErrCheckpoint
		}
		used += len(b) + 1
		seen[a.ID] = true
	}
	return nil
}

func ValidateCheckpointResult(r RuntimeCheckpointResult) error {
	if r.validateHeader() != nil {
		return ErrCheckpoint
	}
	states, err := validateCheckpointJobs(r.Jobs)
	if err != nil {
		return err
	}
	if r.Alerts == nil || len(r.Alerts) > MaxCheckpointAlerts {
		return ErrCheckpoint
	}
	seen := map[string]bool{}
	for _, a := range r.Alerts {
		if !r.matchesAlert(a) || seen[a.ID] || states[a.Handle] != "VIOLATION_PROVISIONAL" {
			return ErrCheckpoint
		}
		seen[a.ID] = true
	}
	if jsonv2.MarshalWrite(&checkpointCounter{}, r, json.DefaultOptionsV1()) != nil {
		return ErrCheckpoint
	}
	return nil
}

func (r RuntimeCheckpointResult) validateHeader() error {
	if r.Version != "runtime-checkpoint-result/v1" || !checkpointIDs(r.SessionID, r.CheckpointID) || r.Sequence <= 0 || r.Sequence > MaxCheckpointCount {
		return ErrCheckpoint
	}
	if !checkpointReferences(r.CaptureRef, r.RuntimeRef, r.ConfigDigest, r.PolicyDigest) || !checkpointClock(r.Window, r.RecordedAt) || r.Prefix.validate() != nil {
		return ErrCheckpoint
	}
	if !slices.Equal(r.Limitations, checkpointLimitations) || r.Omitted > MaxCheckpointRecords*policy.MaxRules {
		return ErrCheckpoint
	}
	return nil
}

func validateCheckpointJobs(jobs []CheckpointJobResult) (map[string]string, error) {
	if len(jobs) == 0 || len(jobs) > 1024 {
		return nil, ErrCheckpoint
	}
	states := map[string]string{}
	for _, job := range jobs {
		if !checkpointIDs(job.Handle) || states[job.Handle] != "" || !slices.Contains([]string{"PROVISIONAL", "VIOLATION_PROVISIONAL", "INCONCLUSIVE", "ERROR"}, job.State) || job.Reasons == nil || len(job.Reasons) > 64 {
			return nil, ErrCheckpoint
		}
		if !checkpointIDs(job.Reasons...) {
			return nil, ErrCheckpoint
		}
		states[job.Handle] = job.State
	}
	return states, nil
}

func (r RuntimeCheckpointResult) matchesAlert(a RuntimeAlert) bool {
	return validateAlert(a) == nil && a.EventIndex < r.Prefix.Count && a.SessionID == r.SessionID && a.CheckpointID == r.CheckpointID && a.Sequence == r.Sequence && a.ConfigDigest == r.ConfigDigest && a.PolicyDigest == r.PolicyDigest && a.CaptureRef == r.CaptureRef && a.RuntimeRef == r.RuntimeRef && !outsideWindow(a.At, &r.Window)
}

func (a RuntimeAlert) Validate() error { return validateAlert(a) }

func validateAlert(a RuntimeAlert) error {
	if !a.Provisional || a.ID != alertID(a) || a.Build.Validate() != nil || !checkpointReferences(a.CaptureRef, a.RuntimeRef, a.ConfigDigest, a.PolicyDigest) || a.EventDigest.Validate() != nil {
		return ErrCheckpoint
	}
	if a.Sequence <= 0 || a.Sequence > MaxCheckpointCount || a.EventIndex < 0 || a.EventIndex >= MaxCheckpointRecords || build.ValidateTime(a.At) != nil || !a.RuleType.Runtime() || runtimeKind(a.RuleType) != a.Kind || !slices.Equal(a.Limitations, checkpointLimitations) {
		return ErrCheckpoint
	}
	var target correlate.TargetBudget
	if !checkpointIDs(a.SessionID, a.CheckpointID, a.Handle, a.HostID, a.BootID, a.ScopeID, a.RuleID) || target.Add(build.Context{Identity: a.Build}) != nil {
		return ErrCheckpoint
	}
	e := correlate.Event{Kind: a.Kind, At: a.At, Source: "TETRAGON", Binary: a.Value, FilePath: a.Value, WriteMask: 2, DestinationAddress: a.Value, DestinationPort: a.Port}
	if _, usable, _ := runtimeMatch(policy.Rule{Type: a.RuleType}, e); !usable {
		return ErrCheckpoint
	}
	return nil
}
