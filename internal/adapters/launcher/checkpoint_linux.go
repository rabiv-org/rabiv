package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

// This mailbox has its own short lock: Capture stdout never waits on role
// launches, control socket output, or the dispatcher's job metadata lock.
type checkpointMailbox struct {
	mu           sync.Mutex
	latest       *CheckpointNotice
	stats        collect.CheckpointStats
	lastSequence int
	invalid      bool
	closed       bool
	committed    int
}

// Background polling cannot consume the calls required for four per-job final
// steps, their cancellation, batch processing, capture drain and session close.
func (d *Dispatcher) AdmitBackground(op monitor.Operation, remaining int) bool {
	if op != monitor.Discover && op != monitor.EvaluateCheckpoint {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	jobs := len(d.jobs)
	if op == monitor.Discover {
		jobs = min(d.config.Limits.MaxJobs, jobs+10)
	}
	return remaining >= 8*jobs+8
}

func decodeCheckpointNotice(line []byte) (CheckpointNotice, bool) {
	var n CheckpointNotice
	if len(line) > 4096 || jsoninput.Decode(line, &n, true) != nil {
		return n, false
	}
	return n, n.State == "CHECKPOINT_COMMITTED" || n.State == "CHECKPOINT_STATS"
}

func (m *checkpointMailbox) register(session string, n CheckpointNotice) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n.State == "CHECKPOINT_STATS" {
		if !n.validStats() || n.Stats.Committed != m.committed || n.Stats.Attempts < m.lastSequence || m.closed {
			m.invalid = true
			return
		}
		m.stats = *n.Stats
		m.closed = true
		return
	}
	if !n.validCommitted(session) || m.closed || n.Sequence <= m.lastSequence {
		m.invalid = true
		return
	}
	if m.latest != nil && (n.Window.From != m.latest.Window.From || n.Window.Until.Before(m.latest.Window.Until) || n.Events < m.latest.Events || n.Containers < m.latest.Containers) {
		m.invalid = true
		return
	}
	m.lastSequence = n.Sequence
	m.committed++
	m.latest = &n
}

func (n CheckpointNotice) validCommitted(session string) bool {
	return n.State == "CHECKPOINT_COMMITTED" && n.Sequence > 0 && n.Sequence <= collect.MaxCheckpoints && n.Reference != nil && n.Reference.Validate() == nil && n.Reference.ID == checkpointObjectID(session, n.Sequence) && n.Window != nil && n.Window.Validate() == nil && n.Stats == nil && n.Events >= 0 && n.Containers >= 0 && n.Events <= collect.MaxCheckpointRecords-n.Containers
}

func (n CheckpointNotice) validStats() bool {
	if n.Stats == nil || n.Reference != nil || n.Window != nil || n.Sequence != 0 || n.Events != 0 || n.Containers != 0 {
		return false
	}
	s := n.Stats
	return s.Attempts >= 0 && s.Attempts <= collect.MaxCheckpoints && s.Committed >= 0 && s.Failed >= 0 && s.Committed+s.Failed == s.Attempts && s.Skipped >= 0 && s.Coalesced >= 0
}

func (m *checkpointMailbox) snapshot() (*CheckpointNotice, collect.CheckpointStats, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.latest, m.stats, m.invalid
}

type checkpointWork struct {
	request         verify.RuntimeCheckpointRequest
	events          int
	captureSequence int
}

func (d *Dispatcher) claimCheckpoint() (checkpointWork, monitor.Reply) {
	n, _, invalid := d.checkpoints.snapshot()
	if invalid {
		return checkpointWork{}, fail("CHECKPOINT_DESCRIPTOR_INVALID")
	}
	d.mu.Lock()
	if d.config.Capture.CheckpointSeconds == 0 || !d.captureBusy || d.processingBusy || d.jobsBusy != 0 || d.checkpointBusy {
		d.mu.Unlock()
		return checkpointWork{}, monitor.Reply{State: "COMPLETED", Code: "NOT_READY"}
	}
	if n == nil || n.Sequence == d.checkpointEvaluated && d.checkpointJobRevision == d.checkpointEvaluatedRevision {
		d.mu.Unlock()
		return checkpointWork{}, monitor.Reply{State: "COMPLETED", Code: "UNCHANGED"}
	}
	if d.checkpointAttempts >= collect.MaxCheckpoints {
		d.mu.Unlock()
		return checkpointWork{}, monitor.Reply{State: "COMPLETED", Code: "BUDGET_EXHAUSTED"}
	}
	q := verify.RuntimeCheckpointRequest{SessionID: d.layout.ID, CheckpointID: evaluationObjectID(d.layout.ID, d.checkpointAttempts+1), Sequence: d.checkpointAttempts + 1, CaptureRef: *n.Reference, ConfigDigest: acquire.Hash(d.configBytes), PolicyDigest: d.pinned.Reference().Digest, HostID: d.config.HostID, BootID: d.manager.bootID, Window: *n.Window, Roles: slices.Clone(d.config.RuntimeRoles), Sensors: slices.Clone(d.deployment.Sensors), RecordedAt: time.Now().UTC()}
	q.PreviousAlerts = slices.Clone(d.checkpointAlerts)
	if len(d.checkpointPrefixes) > 0 {
		prefix := d.checkpointPrefixes[len(d.checkpointPrefixes)-1]
		q.PreviousPrefix = &prefix
	}
	for _, j := range d.jobs {
		q.Targets = append(q.Targets, verify.CheckpointTarget{Handle: j.handle, Binding: j.binding, Job: j.info})
	}
	if len(q.Targets) == 0 {
		d.mu.Unlock()
		return checkpointWork{}, monitor.Reply{State: "COMPLETED", Code: "NO_TARGETS"}
	}
	slices.SortFunc(q.Targets, func(a, b verify.CheckpointTarget) int { return strings.Compare(a.Handle, b.Handle) })
	d.checkpointBusy = true
	d.checkpointAttempts++
	d.checkpointEvaluated = n.Sequence
	d.checkpointEvaluatedRevision = d.checkpointJobRevision
	d.mu.Unlock()
	return checkpointWork{request: q, events: n.Events, captureSequence: n.Sequence}, monitor.Reply{}
}

func (d *Dispatcher) evaluateCheckpoint(ctx context.Context) monitor.Reply {
	// Enforce useful CPU time at the privileged boundary too, leaving the
	// caller's remaining total operation budget for owned stop and terminal ACK.
	workContext, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	work, reply := d.claimCheckpoint()
	if reply.State != "" {
		return reply
	}
	defer func() { d.mu.Lock(); d.checkpointBusy = false; d.mu.Unlock() }()
	q := work.request
	ref, err := d.correlateCheckpoint(workContext, q, work.captureSequence)
	if err != nil {
		return checkpointFailure(err, "CHECKPOINT_CORRELATION_FAILED")
	}
	q.RuntimeRef = ref
	ack, err := d.assessCheckpoint(workContext, q)
	if err != nil {
		return checkpointFailure(err, "CHECKPOINT_ASSESSMENT_FAILED")
	}
	if ack.Prefix == nil || ack.Prefix.Count != work.events || ack.Prefix.Digest.Validate() != nil || !d.admitCheckpointAlerts(q, ack.Alerts) {
		return fail("CHECKPOINT_ALERT_BINDING_FAILED")
	}
	d.mu.Lock()
	d.checkpointPrefixes = append(d.checkpointPrefixes, *ack.Prefix)
	d.mu.Unlock()
	return monitor.Reply{State: "COMPLETED", Reference: &ack.Reference}
}

func (d *Dispatcher) correlateCheckpoint(ctx context.Context, q verify.RuntimeCheckpointRequest, captureSequence int) (artifact.ObjectReference, error) {
	in := CheckpointCollectInput{InputHeader: d.Header(), Request: q, CaptureSequence: captureSequence, CaptureChannel: d.layout.Capture.Path, MetadataChannel: d.layout.FetchCollector.Path, OutputChannel: d.layout.Evidence.Path}
	b, err := d.invoke(ctx, roleInvocation{Operation: monitor.EvaluateCheckpoint}, in, nil)
	if err != nil {
		return artifact.ObjectReference{}, err
	}
	var ack CheckpointACK
	if jsoninput.Decode(b, &ack, true) != nil || ack.Reference.Validate() != nil || ack.Reference.ID != "runtime-"+q.CheckpointID || len(ack.Alerts) != 0 || ack.Prefix != nil {
		return artifact.ObjectReference{}, ErrRole
	}
	return ack.Reference, nil
}

func (d *Dispatcher) assessCheckpoint(ctx context.Context, q verify.RuntimeCheckpointRequest) (CheckpointACK, error) {
	in := CheckpointAssessInput{InputHeader: d.Header(), Request: q, PolicyPath: d.layout.PolicyPath, RuntimeChannel: d.layout.Evidence.Path, StaticChannel: d.layout.Artifact.Path, ReportChannel: d.layout.Assessment.Path}
	b, err := d.invoke(ctx, roleInvocation{Operation: monitor.EvaluateCheckpoint, CheckpointVerify: true}, in, nil)
	var ack CheckpointACK
	if err != nil {
		return ack, err
	}
	if jsoninput.Decode(b, &ack, true) != nil || ack.Reference.Validate() != nil || ack.Reference.ID != q.CheckpointID {
		return ack, ErrRole
	}
	return ack, nil
}

func checkpointFailure(err error, code string) monitor.Reply {
	switch {
	case errors.Is(err, ErrCleanup):
		return fail("CLEANUP_UNCONFIRMED")
	case errors.Is(err, errRoleInputLimit):
		return monitor.Reply{State: "COMPLETED", Code: "METADATA_BUDGET_EXHAUSTED"}
	default:
		return fail(code)
	}
}

func (d *Dispatcher) admitCheckpointAlerts(q verify.RuntimeCheckpointRequest, alerts []verify.RuntimeAlert) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(alerts) > verify.MaxCheckpointAlerts {
		return false
	}
	byHandle := map[string]verify.CheckpointTarget{}
	for _, t := range q.Targets {
		byHandle[t.Handle] = t
	}
	ledger := slices.Clone(d.checkpointAlerts)
	seen := map[string]bool{}
	for _, a := range ledger {
		seen[a.ID] = true
	}
	for _, a := range alerts {
		t, exists := byHandle[a.Handle]
		if !exists || !checkpointAlertMatches(q, t, a) {
			return false
		}
		if !seen[a.ID] {
			ledger = append(ledger, a)
			seen[a.ID] = true
		}
	}
	b, err := json.Marshal(ledger)
	if err != nil || len(ledger) > verify.MaxCheckpointAlerts || len(b) > verify.MaxCheckpointAlertBytes {
		return false
	}
	d.checkpointAlerts = ledger
	return true
}

func checkpointAlertMatches(q verify.RuntimeCheckpointRequest, t verify.CheckpointTarget, a verify.RuntimeAlert) bool {
	return t.Binding == "MATCHED" && a.Validate() == nil && a.SessionID == q.SessionID && a.CheckpointID == q.CheckpointID && a.Sequence == q.Sequence && a.Build == t.Job.Build.Identity && a.ConfigDigest == q.ConfigDigest && a.PolicyDigest == q.PolicyDigest && a.RuntimeRef == q.RuntimeRef && a.CaptureRef == q.CaptureRef && a.HostID == q.HostID && a.BootID == q.BootID
}
