package launcher

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
)

func noticeFixture(sequence int) CheckpointNotice {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ref := artifact.ObjectReference{ID: checkpointObjectID("session", sequence), Digest: acquire.Hash([]byte("snapshot"))}
	return CheckpointNotice{State: "CHECKPOINT_COMMITTED", Sequence: sequence, Reference: &ref, Window: &evidence.ObservationWindow{From: start, Until: start.Add(time.Duration(sequence) * time.Second)}, Events: sequence, Containers: 1}
}

func TestCaptureCheckpointFramesDoNotBecomeControlNotificationsOrFinalACK(t *testing.T) {
	var mailbox checkpointMailbox
	ready := 0
	out := &roleOutput{limit: monitor.MaxReplyBytes, operation: monitor.StartCapture, notify: func(monitor.Reply) { ready++ }, checkpoint: func(n CheckpointNotice) { mailbox.register("session", n) }}
	frames := []any{map[string]string{"capture": "INPUT_STREAMS_READY", "coverage": "UNKNOWN", "event_loss": "UNKNOWN"}, noticeFixture(1), noticeFixture(2), CheckpointNotice{State: "CHECKPOINT_STATS", Stats: &collect.CheckpointStats{Attempts: 2, Committed: 2}}}
	for _, frame := range frames {
		b, err := json.Marshal(frame)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range append(b, '\n') {
			if _, err := out.Write([]byte{c}); err != nil {
				t.Fatal(err)
			}
		}
	}
	final := artifact.ObjectReference{ID: "capture-session", Digest: acquire.Hash([]byte("final"))}
	b, _ := json.Marshal(final)
	if _, err := out.Write(b); err != nil {
		t.Fatal(err)
	}
	latest, stats, invalid := mailbox.snapshot()
	if invalid || latest.Sequence != 2 || stats.Committed != 2 || ready != 1 || !knownACK(monitor.StartCapture, out.snapshot()) {
		t.Fatalf("framing/mailbox: latest=%+v stats=%+v invalid=%v ready=%d final=%s", latest, stats, invalid, ready, out.snapshot())
	}
	if strings.Contains(string(out.snapshot()), "CHECKPOINT") {
		t.Fatal("checkpoint descriptor entered terminal ACK")
	}
}

func TestCheckpointMailboxRejectsForeignReplayedAndInconsistentPrefixes(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*CheckpointNotice)
	}{
		{"foreign", func(n *CheckpointNotice) { n.Reference.ID = "checkpoint-foreign-2" }},
		{"replay", func(n *CheckpointNotice) { n.Sequence = 1; n.Reference.ID = checkpointObjectID("session", 1) }},
		{"window", func(n *CheckpointNotice) { n.Window.From = n.Window.From.Add(time.Second) }},
		{"regression", func(n *CheckpointNotice) { n.Events = 0 }},
		{"records", func(n *CheckpointNotice) { n.Events = collect.MaxCheckpointRecords }},
		{"sequence", func(n *CheckpointNotice) { n.Sequence = collect.MaxCheckpoints + 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m checkpointMailbox
			m.register("session", noticeFixture(1))
			n := noticeFixture(2)
			tc.edit(&n)
			m.register("session", n)
			latest, _, invalid := m.snapshot()
			if !invalid || latest.Sequence != 1 {
				t.Fatalf("bad frame replaced registered checkpoint: %+v invalid=%v", latest, invalid)
			}
		})
	}
}

func TestCheckpointRolesKeepExistingProcessingAuthority(t *testing.T) {
	d := deploymentFixture()
	for _, verifier := range []bool{false, true} {
		i := invocationFixture(monitor.EvaluateCheckpoint)
		i.CheckpointVerify = verifier
		baseline := invocationFixture(monitor.ProcessCapture)
		command, executable := "process-checkpoint", d.Binaries.Collector
		if verifier {
			baseline.Operation = monitor.Assess
			command, executable = "assess-checkpoint", d.Binaries.Verifier
		}
		path, args, err := d.roleCommand(i)
		if err != nil || path != executable || !slices.Equal(args, []string{command, "--request", i.InputPath}) {
			t.Fatalf("checkpoint command: %s %v %v", path, args, err)
		}
		got, err := d.roleProperties(i, 180)
		if err != nil {
			t.Fatal(err)
		}
		want, err := d.roleProperties(baseline, 180)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("checkpoint broadened authority: got=%v want=%v err=%v", got, want, err)
		}
	}
}

func TestBackgroundOperationAdmissionPreservesFinalCapacity(t *testing.T) {
	c, j := registeredFixture()
	c.Limits = c.Limits.Defaults()
	d := &Dispatcher{config: c, jobs: map[string]*jobState{"job": {info: j}}}
	for _, tc := range []struct {
		op      monitor.Operation
		reserve int
	}{{monitor.EvaluateCheckpoint, 16}, {monitor.Discover, 96}} {
		if d.AdmitBackground(tc.op, tc.reserve-1) || !d.AdmitBackground(tc.op, tc.reserve) {
			t.Fatalf("incorrect reserve for %s", tc.op)
		}
	}
	for _, op := range []monitor.Operation{monitor.Cancel, monitor.ProcessCapture, monitor.Assess, monitor.FinishSession} {
		if !d.AdmitBackground(op, 0) {
			t.Fatalf("reserved final operation rejected: %s", op)
		}
	}
	q := monitor.Request{Version: monitor.ControlVersion, ID: "request", Session: "session", Operation: monitor.EvaluateCheckpoint, Job: "foreign"}
	if q.Validate() == nil {
		t.Fatal("checkpoint accepted caller-selected job")
	}
	baseline := initialReservation(c)
	c.Capture.CheckpointSeconds = 2
	if initialReservation(c)-baseline != collect.MaxCheckpointWritesBytes {
		t.Fatal("checkpoint writes not reserved")
	}
}

func TestCheckpointMetadataRefreshUsesNewBoundedEvaluationIdentity(t *testing.T) {
	c, info := registeredFixture()
	c.Capture.CheckpointSeconds = 5
	p, err := policyFixture()
	if err != nil {
		t.Fatal(err)
	}
	d := &Dispatcher{config: c, configBytes: []byte("config"), pinned: p, layout: Layout{ID: "session"}, captureBusy: true, jobs: map[string]*jobState{"job": {handle: "job", info: info, binding: "MATCHED"}}, manager: roleManager{bootID: "boot"}}
	d.checkpoints.register("session", noticeFixture(1))
	first, reply := d.claimCheckpoint()
	if reply.State != "" || first.request.Sequence != 1 || first.request.CheckpointID != "evaluation-session-1" || first.captureSequence != 1 {
		t.Fatalf("initial evaluation: %+v %+v", first, reply)
	}
	d.checkpointBusy = false
	if _, reply = d.claimCheckpoint(); reply.Code != "UNCHANGED" {
		t.Fatal("unchanged metadata repeated correlation", reply)
	}
	d.checkpointJobRevision++
	second, reply := d.claimCheckpoint()
	if reply.State != "" || second.request.CaptureRef != first.request.CaptureRef || second.request.Sequence != 2 || second.request.CheckpointID == first.request.CheckpointID {
		t.Fatalf("updated metadata reused immutable result ID: %+v %+v", second, reply)
	}
	d.checkpointBusy = false
	d.checkpointAttempts = collect.MaxCheckpoints
	d.checkpointJobRevision++
	if _, reply = d.claimCheckpoint(); reply.Code != "BUDGET_EXHAUSTED" {
		t.Fatal("metadata churn exceeded evaluation budget", reply)
	}
}
