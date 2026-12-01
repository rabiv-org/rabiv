package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

func hostNamespaceFixture() (correlate.Capture, Request) {
	c, q := relevanceFixture()
	c.CaptureID = "capture-" + q.SessionID
	c.HostPIDNamespace = 42
	c.Events[0].NativeKind, c.Events[0].PID = "process_exec", 10
	c.Events[0].PIDNamespace = correlate.PIDNamespace{Inum: 99}
	c.Events = append(c.Events, correlate.Event{Kind: correlate.ProcessExec, NativeKind: "process_exec", At: c.Events[0].At, Source: "TETRAGON", ExecID: "host-exec", PID: 11, Binary: "/usr/bin/systemctl", PIDNamespace: correlate.PIDNamespace{Inum: 42, IsHost: true}})
	return c, q
}

func runtimeAllowPolicy(t *testing.T) policy.Pinned {
	t.Helper()
	p, err := policy.Decode([]byte(`{"schema_version":1,"id":"policy","version":"1","rules":[{"id":"allow","type":"process.allow","parameters":{"executables":["/bin/tool"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHostNamespaceExclusionPreservesEvidence(t *testing.T) {
	c, q := hostNamespaceFixture()
	c.Events[0].ParentExecID = "" // An absent parent must not create a linked empty ID.
	s := produceRuntime(t, c, &q, "runner", false)
	a, err := Assess(t.Context(), Sources{Runtime: s}, Checks{}, q, runtimeAllowPolicy(t))
	if err != nil || a.Status != NoViolationObserved || a.Rules[0].Evaluated != 1 || len(a.Rules[0].Findings) != 0 || !slices.Contains(a.Rules[0].Reasons, "HOST_EXECUTION_OUT_OF_SCOPE") {
		t.Fatalf("host candidate affected job allowlist: status=%s rules=%+v err=%v", a.Status, a.Rules, err)
	}
	var record runtimeRecord
	if json.Unmarshal(s["runtime"], &record) != nil || len(record.Result.Events) != 2 || record.Result.Events[1].Event != c.Events[1] || record.Result.Events[1].Resolution != "NO_CONTAINER_ID" || record.Result.Events[1].ProcessObserved {
		t.Fatal("host exclusion rewrote attribution or lost original observation")
	}
	if a.Runtime.Coverage != evidence.CoverageUnknown || !slices.Contains(a.Runtime.Gaps, evidence.Gap{Code: evidence.UnresolvedScope}) {
		t.Fatal("host exclusion promoted coverage or removed shared gaps")
	}
}

func TestHostNamespaceDoesNotExcludeOtherEventFamilies(t *testing.T) {
	for _, tc := range []struct {
		kind correlate.EventKind
		rule string
	}{
		{correlate.TCPConnect, `"type":"network.tcp.deny","parameters":{"destinations":[{"cidr":"192.0.2.1/32"}]}`},
		{correlate.FileWriteIntent, `"type":"file.write_intent.deny","parameters":{"directories":["/protected"]}`},
	} {
		c, q := hostNamespaceFixture()
		e := c.Events[1]
		e.Kind, e.NativeKind = tc.kind, "process_kprobe"
		e.FilePath, e.WriteMask, e.DestinationAddress, e.DestinationPort = "/protected/key", 2, "192.0.2.1", 443
		c.Events = append(c.Events, e)
		q.Sensors = append(q.Sensors, tc.kind)
		p, err := policy.Decode([]byte(`{"schema_version":1,"id":"p","version":"1","rules":[{"id":"rule",` + tc.rule + `}]}`))
		if err != nil {
			t.Fatal(err)
		}
		s := produceRuntime(t, c, &q, "runner", false)
		a, err := Assess(t.Context(), Sources{Runtime: s}, Checks{}, q, p)
		if err != nil || a.Status != Inconclusive || !slices.Contains(a.Rules[0].Reasons, "UNRESOLVED_RUNTIME_CANDIDATE") {
			t.Fatalf("host exec classification hid %s candidate: %+v %v", tc.kind, a, err)
		}
	}
}

func TestHostNamespaceGuardRemainsConservative(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*correlate.Capture)
		want Status
	}{
		{"no_host_witness", func(c *correlate.Capture) { c.HostPIDNamespace = 0 }, Inconclusive},
		{"legacy_event", func(c *correlate.Capture) { c.Events[1].PIDNamespace = correlate.PIDNamespace{} }, Inconclusive},
		{"missing_inode", func(c *correlate.Capture) { c.Events[1].PIDNamespace.Inum = 0 }, Inconclusive},
		{"missing_or_false_host_flag", func(c *correlate.Capture) { c.Events[1].PIDNamespace.IsHost = false }, Inconclusive},
		{"contradictory_inode", func(c *correlate.Capture) { c.Events[1].PIDNamespace.Inum = 99 }, Inconclusive},
		{"different_source", func(c *correlate.Capture) { c.Events[1].Source = "OTHER" }, Inconclusive},
		{"missing_native_kind", func(c *correlate.Capture) { c.Events[1].NativeKind = "" }, Inconclusive},
		{"missing_pid", func(c *correlate.Capture) { c.Events[1].PID = 0 }, Inconclusive},
		{"unresolved_container", func(c *correlate.Capture) { c.Events[1].ContainerID = strings.Repeat("f", 19) }, Inconclusive},
		{"positive_binding_wins", func(c *correlate.Capture) { c.Events[1].ContainerID = c.Containers[0].ID }, Violation},
		{"bound_exec_identity", func(c *correlate.Capture) { c.Events[1].ExecID = c.Events[0].ExecID }, Inconclusive},
		{"bound_parent_identity", func(c *correlate.Capture) { c.Events[1].ParentExecID = c.Events[0].ExecID }, Inconclusive},
		{"child_only_linkage", func(c *correlate.Capture) { c.Events[0].ParentExecID = c.Events[1].ExecID }, NoViolationObserved},
		{"conflicting_duplicate_namespace", func(c *correlate.Capture) {
			e := c.Events[1]
			e.PIDNamespace = correlate.PIDNamespace{}
			c.Events = append(c.Events, e)
		}, Inconclusive},
		{"ambiguous_prefix", func(c *correlate.Capture) {
			for _, suffix := range []string{"a", "b"} {
				o := c.Containers[0]
				o.ID = strings.Repeat("c", 63) + suffix
				c.Containers = append(c.Containers, o)
			}
			c.Events[1].ContainerID = strings.Repeat("c", 17)
		}, Inconclusive},
		{"ambiguous_epochs", func(c *correlate.Capture) {
			o := c.Containers[0]
			o.ID = strings.Repeat("c", 64)
			c.Containers = append(c.Containers, o)
			start := o.StartedAt.Add(-time.Second)
			o.StartedAt = &start
			c.Containers = append(c.Containers, o)
			c.Events[1].ContainerID = o.ID
		}, Inconclusive},
		{"local_loss", func(c *correlate.Capture) { c.Dropped = 1 }, Inconclusive},
		{"source_loss", func(c *correlate.Capture) {
			n := uint64(3)
			c.Events = append(c.Events, correlate.Event{Kind: correlate.SourceLoss, At: c.Events[0].At, Source: "TETRAGON", LossCount: &n})
		}, Inconclusive},
		{"truncated", func(c *correlate.Capture) { c.Gaps = []evidence.Gap{{Code: evidence.TruncatedRecord}} }, Inconclusive},
		{"interrupted", func(c *correlate.Capture) { c.Interrupted = true }, Inconclusive},
		{"host_only_is_not_job_observation", func(c *correlate.Capture) { c.Events = c.Events[1:] }, Inconclusive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, q := hostNamespaceFixture()
			tc.edit(&c)
			s := produceRuntime(t, c, &q, "runner", false)
			a, err := Assess(t.Context(), Sources{Runtime: s}, Checks{}, q, runtimeAllowPolicy(t))
			if err != nil || a.Status != tc.want {
				t.Fatalf("namespace guard: status=%s rules=%+v err=%v", a.Status, a.Rules, err)
			}
			code := "UNRESOLVED_RUNTIME_CANDIDATE"
			switch tc.name {
			case "local_loss", "source_loss":
				code = "EVENT_LOSS_REPORTED"
			case "truncated":
				code = "TRUNCATED_RECORD"
			case "interrupted":
				code = "RUNTIME_NOT_FINALIZED"
			case "host_only_is_not_job_observation":
				code = "NO_ELIGIBLE_RUNTIME_OBSERVATION"
			case "positive_binding_wins":
				code = "RUNTIME_RULE_VIOLATED"
			case "child_only_linkage":
				code = "HOST_EXECUTION_OUT_OF_SCOPE"
			}
			if !slices.Contains(a.Rules[0].Reasons, code) {
				t.Fatalf("case passed for an unrelated reason: want=%s rules=%+v", code, a.Rules)
			}
			if tc.want == Violation && len(a.Rules[0].Findings) != 1 || tc.want != Violation && len(a.Rules[0].Findings) != 0 {
				t.Fatal("namespace metadata changed confirmed findings")
			}
			if tc.name == "host_only_is_not_job_observation" && (a.Rules[0].Evaluated != 0 || !slices.Contains(a.Rules[0].Reasons, "NO_ELIGIBLE_RUNTIME_OBSERVATION")) {
				t.Fatal("host observation supplied job assurance")
			}
		})
	}
}

func TestHostNamespaceLegacyPrefixEncodingIsUnchanged(t *testing.T) {
	c, q := relevanceFixture()
	s := produceRuntime(t, c, &q, "runner", false)
	var r runtimeRecord
	if err := json.Unmarshal(s["runtime"], &r); err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte("rabiv-runtime-event-prefix/v1\n"))
	for _, e := range c.Events {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "pid_namespace") {
			t.Fatal("absent namespace changed legacy event bytes")
		}
		_, _ = h.Write(b)
		_, _ = h.Write([]byte{'\n'})
	}
	actual, err := runtimePrefixes(t.Context(), r, []int{len(c.Events)})
	if err != nil || actual[len(c.Events)].Value != hex.EncodeToString(h.Sum(nil)) {
		t.Fatalf("legacy prefix changed: %+v %v", actual, err)
	}
}

func TestHostNamespaceLegacyRecordStaysConservative(t *testing.T) {
	c, q := hostNamespaceFixture()
	s := produceRuntime(t, c, &q, "", true)
	a, err := Assess(t.Context(), Sources{Runtime: s}, Checks{}, q, runtimeAllowPolicy(t))
	if err != nil || a.Status != Inconclusive || !slices.Contains(a.Rules[0].Reasons, "UNRESOLVED_RUNTIME_CANDIDATE") {
		t.Fatalf("legacy assurance changed: %+v %v", a, err)
	}
}

func rewriteNamespaceRecord(t *testing.T, source assessmentSource, q *Request, edit func(*runtimeRecord)) {
	t.Helper()
	var r runtimeRecord
	if err := json.Unmarshal(source["runtime"], &r); err != nil {
		t.Fatal(err)
	}
	edit(&r)
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	source["runtime"] = b
	m, err := v1.DecodeEvidenceManifest(source[q.EvidenceRef.ID])
	if err != nil {
		t.Fatal(err)
	}
	m.Payload.Reference = testReference("runtime", b)
	b, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	source[q.EvidenceRef.ID] = b
	ref := testReference(q.EvidenceRef.ID, b)
	q.EvidenceRef = &ref
}

func TestHostNamespaceContextRejectsSubstitution(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*runtimeRecord)
	}{
		{"zero_inode", func(r *runtimeRecord) { r.Uncertainty.HostPIDNamespace.Inum = 0 }},
		{"host", func(r *runtimeRecord) { r.Uncertainty.HostPIDNamespace.HostID = "other" }},
		{"boot", func(r *runtimeRecord) { r.Uncertainty.HostPIDNamespace.BootID = "other" }},
		{"capture", func(r *runtimeRecord) { r.Uncertainty.HostPIDNamespace.CaptureID = "other" }},
		{"session", func(r *runtimeRecord) {
			r.CaptureRef.ID = "capture-other-session"
			r.Uncertainty.HostPIDNamespace.CaptureID = r.CaptureRef.ID
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, q := hostNamespaceFixture()
			s := produceRuntime(t, c, &q, "runner", false)
			rewriteNamespaceRecord(t, s, &q, tc.edit)
			a, err := Assess(t.Context(), Sources{Runtime: s}, Checks{}, q, runtimeAllowPolicy(t))
			if err != nil || a.Status != AssessmentError || !slices.Contains(a.Rules[0].Reasons, "RUNTIME_OBJECT_INVALID_BINDING") {
				t.Fatalf("namespace substitution accepted: %+v %v", a, err)
			}
		})
	}
}

func TestHostNamespaceCheckpointAndFinalIntegrity(t *testing.T) {
	c, final := hostNamespaceFixture()
	c.CaptureID = "checkpoint-" + final.SessionID + "-1"
	source := produceRuntime(t, c, &final, "runner", false)
	var record runtimeRecord
	if err := json.Unmarshal(source["runtime"], &record); err != nil {
		t.Fatal(err)
	}
	p := runtimeAllowPolicy(t)
	q := RuntimeCheckpointRequest{SessionID: final.SessionID, CheckpointID: "evaluation-session-1", Sequence: 1, CaptureRef: record.CaptureRef, RuntimeRef: testReference("runtime", source["runtime"]), ConfigDigest: acquire.Hash([]byte("config")), PolicyDigest: p.Reference().Digest, HostID: c.HostID, BootID: c.BootID, Window: c.Window, Roles: final.Roles, Sensors: final.Sensors, RecordedAt: final.RecordedAt, Targets: []CheckpointTarget{{Handle: "job-7", Binding: "MATCHED", Job: acquire.DiscoveredJob{Build: final.Build, Name: "build", Status: "running", StartedAt: &final.JobWindow.From}}}}
	early, err := EvaluateRuntimeCheckpoint(t.Context(), source, q, p)
	if err != nil || early.Jobs[0].State != "PROVISIONAL" || len(early.Alerts) != 0 || !slices.Contains(early.Jobs[0].Reasons, "HOST_EXECUTION_OUT_OF_SCOPE") {
		t.Fatalf("checkpoint namespace guard: %+v %v", early, err)
	}
	for _, edit := range []func(*RuntimeCheckpointRequest){
		func(v *RuntimeCheckpointRequest) { v.SessionID = "foreign-session" },
		func(v *RuntimeCheckpointRequest) { v.HostID = "foreign-host" },
		func(v *RuntimeCheckpointRequest) { v.BootID = "foreign-boot" },
	} {
		v := q
		edit(&v)
		if _, err := EvaluateRuntimeCheckpoint(t.Context(), source, v, p); err == nil {
			t.Fatal("checkpoint accepted foreign namespace context")
		}
	}
	c.CaptureID = "capture-" + final.SessionID
	source = produceRuntime(t, c, &final, "runner", false)
	final.CheckpointPrefixes = []RuntimePrefix{early.Prefix}
	a, err := Assess(t.Context(), Sources{Runtime: source}, Checks{}, final, p)
	if err != nil || a.Status != NoViolationObserved {
		t.Fatalf("same host witness/event prefix failed final assessment: %+v %v", a, err)
	}
	for _, tc := range []struct {
		name string
		edit func(*runtimeRecord)
	}{
		{"baseline_changed", func(r *runtimeRecord) { r.Uncertainty.HostPIDNamespace.Inum++ }},
		{"baseline_removed", func(r *runtimeRecord) { r.Uncertainty.HostPIDNamespace = correlate.HostPIDNamespace{} }},
		{"event_namespace_changed", func(r *runtimeRecord) { r.Result.Events[1].Event.PIDNamespace.Inum++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			qFinal := final
			s := produceRuntime(t, c, &qFinal, "runner", false)
			rewriteNamespaceRecord(t, s, &qFinal, tc.edit)
			a, err := Assess(t.Context(), Sources{Runtime: s}, Checks{}, qFinal, p)
			if err != nil || a.Status != AssessmentError || !slices.Contains(a.Rules[0].Reasons, "CHECKPOINT_EVENT_PREFIX_MISMATCH") {
				t.Fatalf("namespace substitution bypassed prefix: %+v %v", a, err)
			}
		})
	}
}
