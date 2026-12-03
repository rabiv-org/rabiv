package verify

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
	provadapter "github.com/rabiv-org/rabiv/internal/adapters/provenance"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

func (s assessmentSource) Put(_ context.Context, id string, r io.Reader, limit int64) (artifact.ObjectReference, error) {
	b, err := acquire.ReadLimit(r, limit)
	if err != nil {
		return artifact.ObjectReference{}, err
	}
	s[id] = b
	return testReference(id, b), nil
}

func relevanceFixture() (correlate.Capture, Request) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	start, end := at.Add(time.Second), at.Add(10*time.Second)
	job := build.Context{Identity: build.Identity{Provider: build.GitLab, Instance: "https://ci.example", ProjectID: "5", JobID: "7"}, PipelineID: "9", Source: &build.SourceRevision{RepositoryURI: "https://ci.example/project", CommitSHA: strings.Repeat("a", 40)}}
	id := strings.Repeat("b", 64)
	c := correlate.Capture{Version: "runtime-capture/v1", CaptureID: "capture", HostID: "host", BootID: "boot", Window: evidence.ObservationWindow{From: at, Until: at.Add(time.Minute)}, Gaps: []evidence.Gap{}, Diagnostics: []correlate.Diagnostic{}, Containers: []correlate.Container{{ID: id, At: start, StartedAt: &start, FinishedAt: &end, JobID: "7", ProjectID: "5", PipelineID: "9", CommitSHA: job.Source.CommitSHA, RawRole: "build", RunnerSystemID: "runner"}}, Events: []correlate.Event{{Kind: correlate.ProcessExec, At: start.Add(time.Second), Source: "TETRAGON", ContainerID: id[:17], ExecID: "exec", ParentExecID: "unseen-parent", Binary: "/bin/tool"}}}
	q := Request{SessionID: "session", WorkflowID: "workflow", AssessmentID: "assessment", Build: job, HostID: "host", BootID: "boot", JobWindow: &evidence.ObservationWindow{From: start, Until: end}, Roles: []build.ContainerRole{build.RoleBuild}, Sensors: []correlate.EventKind{correlate.ProcessExec}, RecordedAt: c.Window.Until}
	return c, q
}

func runtimeDenyPolicy(t *testing.T) policy.Pinned {
	t.Helper()
	p, err := policy.Decode([]byte(`{"schema_version":1,"id":"policy","version":"1","rules":[{"id":"deny","type":"process.deny","parameters":{"executables":["/bin/forbidden"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func produceRuntime(t *testing.T, c correlate.Capture, q *Request, runner string, legacy bool) assessmentSource {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	s := assessmentSource{c.CaptureID: raw}
	ref := testReference(c.CaptureID, raw)
	if legacy {
		out, err := collect.Produce(t.Context(), s, s, ref, []build.Context{q.Build}, q.Build.Identity, q.WorkflowID, "evidence", q.RecordedAt, 64<<20)
		if err != nil {
			t.Fatal(err)
		}
		q.EvidenceRef = &out
		return s
	}
	rows, err := collect.ProduceBatch(t.Context(), s, s, collect.BatchRequest{Capture: ref, Targets: []collect.Target{{Build: q.Build, WorkflowID: q.WorkflowID, ManifestID: "evidence"}}, ID: "runtime", RunnerSystemID: runner, HostID: c.HostID, BootID: c.BootID, At: q.RecordedAt, MaxCapture: 64 << 20})
	if err != nil || len(rows) != 1 || rows[0].Reference == nil {
		t.Fatalf("batch acquisition failed before relevance assessment: %+v %v", rows, err)
	}
	q.EvidenceRef = rows[0].Reference
	return s
}

func TestJobScopedRuntimeUncertainty(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*correlate.Capture)
	}{
		{"benign_unattributed_exec", func(c *correlate.Capture) {
			c.Events = append(c.Events, correlate.Event{Kind: correlate.ProcessExec, At: c.Events[0].At, Source: "TETRAGON", ExecID: "unknown", Binary: "/bin/other"})
		}},
		{"exit_without_own_exec", func(c *correlate.Capture) {
			e := c.Events[0]
			e.Kind, e.ExecID, e.ParentExecID = correlate.ProcessExit, "fork-exit", "exec"
			c.Events = append(c.Events, e)
		}},
		{"different_rule_family", func(c *correlate.Capture) {
			e := c.Events[0]
			e.Kind, e.ExecID = correlate.TCPConnect, "unseen-network-process"
			e.DestinationAddress, e.DestinationPort = "192.0.2.1", 443
			c.Events = append(c.Events, e)
		}},
		{"expired_foreign_metadata", func(c *correlate.Capture) {
			start, end := c.Window.From.Add(-time.Hour), c.Window.From.Add(-time.Minute)
			c.Containers = append(c.Containers, correlate.Container{ID: strings.Repeat("c", 64), At: c.Window.From, StartedAt: &start, FinishedAt: &end})
		}},
		{"prestart_and_lifecycle_metadata", func(c *correlate.Capture) {
			o := c.Containers[0]
			o.StartedAt, o.FinishedAt, o.At, o.Action = nil, nil, c.Window.From, "create"
			c.Containers = append(c.Containers, o)
			o.Action = ""
			c.Containers = append(c.Containers, o)
			o.Action, o.At = "start", c.Events[0].At
			c.Containers = append(c.Containers, o)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, q := relevanceFixture()
			tc.change(&c)
			source := produceRuntime(t, c, &q, "runner", false)
			a, err := Assess(t.Context(), Sources{Runtime: source}, Checks{}, q, runtimeDenyPolicy(t))
			if err != nil || a.Status != NoViolationObserved || len(a.Rules) != 1 || a.Rules[0].Evaluated != 1 || a.Runtime.Coverage != evidence.CoverageUnknown {
				t.Fatalf("job-relevant exec assessment: status=%s rules=%+v problems=%+v err=%v", a.Status, a.Rules, a.Problems, err)
			}
		})
	}
}

func TestRelevantRuntimeUncertaintyRemainsConservative(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(*correlate.Capture)
		want     Status
		code     string
		findings int
	}{
		{"unattributed_possible_violation", func(c *correlate.Capture) {
			e := c.Events[0]
			e.ContainerID, e.ExecID, e.Binary = "", "unknown", "/bin/forbidden"
			c.Events = append(c.Events, e)
		}, Inconclusive, "UNRESOLVED_RUNTIME_CANDIDATE", 0},
		{"unattributed_unusable_value", func(c *correlate.Capture) {
			e := c.Events[0]
			e.ContainerID, e.ExecID, e.Binary = "", "unknown", ""
			c.Events = append(c.Events, e)
		}, Inconclusive, "UNRESOLVED_RUNTIME_CANDIDATE", 0},
		{"only_unattributed_benign_events", func(c *correlate.Capture) { c.Events[0].ContainerID = "" }, Inconclusive, "NO_ELIGIBLE_RUNTIME_OBSERVATION", 0},
		{"ambiguous_prefix", func(c *correlate.Capture) {
			o := c.Containers[0]
			e := c.Events[0]
			c.Events[0].ContainerID = o.ID
			e.ExecID = "ambiguous"
			c.Events = append(c.Events, e)
			o.ID = o.ID[:63] + "c"
			c.Containers = append(c.Containers, o)
		}, Inconclusive, "UNRESOLVED_RUNTIME_CANDIDATE", 0},
		{"missing_scope_metadata", func(c *correlate.Capture) {
			o := c.Containers[0]
			o.ID, o.StartedAt, o.FinishedAt = strings.Repeat("c", 64), nil, nil
			c.Containers = append(c.Containers, o)
		}, Inconclusive, "SCOPE_METADATA_UNAVAILABLE", 0},
		{"truncated_capture", func(c *correlate.Capture) { c.Gaps = append(c.Gaps, evidence.Gap{Code: evidence.TruncatedRecord}) }, Inconclusive, "TRUNCATED_RECORD", 0},
		{"source_loss", func(c *correlate.Capture) {
			n := uint64(2)
			c.Events = append(c.Events, correlate.Event{Kind: correlate.SourceLoss, At: c.Events[0].At, Source: "TETRAGON", LossCount: &n})
		}, Inconclusive, "EVENT_LOSS_REPORTED", 0},
		{"local_loss", func(c *correlate.Capture) { c.Dropped = 1 }, Inconclusive, "EVENT_LOSS_REPORTED", 0},
		{"interrupted", func(c *correlate.Capture) { c.Interrupted = true }, Inconclusive, "RUNTIME_NOT_FINALIZED", 0},
		{"confirmed_violation_with_loss", func(c *correlate.Capture) { c.Events[0].Binary = "/bin/forbidden"; c.Dropped = 1 }, Violation, "EVENT_LOSS_REPORTED", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, q := relevanceFixture()
			tc.change(&c)
			source := produceRuntime(t, c, &q, "runner", false)
			a, err := Assess(t.Context(), Sources{Runtime: source}, Checks{}, q, runtimeDenyPolicy(t))
			if err != nil || a.Status != tc.want || len(a.Rules) != 1 || !slices.Contains(a.Rules[0].Reasons, tc.code) || len(a.Rules[0].Findings) != tc.findings {
				t.Fatalf("uncertainty lost or assigned a violation: %+v err=%v", a, err)
			}
			if tc.name == "only_unattributed_benign_events" && a.Rules[0].Evaluated != 0 {
				t.Fatal("unknown identity counted as job observation")
			}
		})
	}
}

func TestProcessLinkageIsRuleRelevant(t *testing.T) {
	c, q := relevanceFixture()
	e := c.Events[0]
	e.Kind, e.ExecID = correlate.TCPConnect, "missing-exec"
	e.DestinationAddress, e.DestinationPort = "192.0.2.1", 443
	c.Events = append(c.Events, e)
	source := produceRuntime(t, c, &q, "runner", false)
	p, err := policy.Decode([]byte(`{"schema_version":1,"id":"p","version":"1","rules":[{"id":"exec","type":"process.deny","parameters":{"executables":["/bin/forbidden"]}},{"id":"tcp","type":"network.tcp.deny","parameters":{"destinations":[{"cidr":"192.0.2.1/32"}]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Assess(t.Context(), Sources{Runtime: source}, Checks{}, q, p)
	if err != nil || a.Rules[0].Status != NoViolationObserved || a.Rules[1].Status != Violation || !slices.Contains(a.Rules[1].Reasons, "PROCESS_LINKAGE_UNAVAILABLE") || len(a.Rules[1].Findings) != 1 {
		t.Fatalf("independent value finding or linkage lost: %+v %v", a, err)
	}
}

func TestLegacyRuntimeUncertaintyRemainsConservative(t *testing.T) {
	c, q := relevanceFixture()
	e := c.Events[0]
	e.ContainerID, e.ExecID = "", "unknown"
	c.Events = append(c.Events, e)
	source := produceRuntime(t, c, &q, "", true)
	a, err := Assess(t.Context(), Sources{Runtime: source}, Checks{}, q, runtimeDenyPolicy(t))
	if err != nil || a.Status != Inconclusive || !slices.Contains(a.Rules[0].Reasons, "UNRESOLVED_RUNTIME_CANDIDATE") {
		t.Fatalf("legacy evidence reinterpreted: %+v %v", a, err)
	}
}

func TestSharedBatchPreservesMissingObservationForEachJob(t *testing.T) {
	c, q := relevanceFixture()
	other := q.Build
	other.Identity.JobID = "8"
	missing := c.Containers[0]
	missing.ID, missing.JobID, missing.StartedAt, missing.FinishedAt = strings.Repeat("c", 64), "8", nil, nil
	c.Containers = append(c.Containers, missing)
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	s := assessmentSource{c.CaptureID: raw}
	rows, err := collect.ProduceBatch(t.Context(), s, s, collect.BatchRequest{Capture: testReference(c.CaptureID, raw), Targets: []collect.Target{{Build: q.Build, WorkflowID: q.WorkflowID, ManifestID: "first"}, {Build: other, WorkflowID: q.WorkflowID, ManifestID: "second"}}, ID: "runtime", RunnerSystemID: "runner", HostID: c.HostID, BootID: c.BootID, At: q.RecordedAt, MaxCapture: 64 << 20})
	if err != nil || len(rows) != 2 || rows[0].Reference == nil || rows[1].Reference == nil {
		t.Fatalf("batch: %+v %v", rows, err)
	}
	for i, want := range []Status{NoViolationObserved, Inconclusive} {
		v := q
		v.EvidenceRef = rows[i].Reference
		if i == 1 {
			v.Build = other
		}
		a, err := Assess(t.Context(), Sources{Runtime: s}, Checks{}, v, runtimeDenyPolicy(t))
		if err != nil || a.Status != want {
			t.Fatalf("job %d: %+v %v", i, a, err)
		}
		if i == 1 && (a.Rules[0].Evaluated != 0 || !slices.Contains(a.Rules[0].Reasons, "SCOPE_METADATA_UNAVAILABLE")) {
			t.Fatal("other job's observation hid missing attribution")
		}
	}
}

func TestUnattributedCandidatesUseEachRulesValues(t *testing.T) {
	for _, tc := range []struct {
		name, rule string
		kind       correlate.EventKind
		value      string
		want       Status
	}{
		{"allowed_exec", `"type":"process.allow","parameters":{"executables":["/bin/tool"]}`, correlate.ProcessExec, "/bin/tool", NoViolationObserved},
		{"unallowed_exec", `"type":"process.allow","parameters":{"executables":["/bin/tool"]}`, correlate.ProcessExec, "/bin/other", Inconclusive},
		{"benign_tcp", `"type":"network.tcp.deny","parameters":{"destinations":[{"cidr":"192.0.2.1/32"}]}`, correlate.TCPConnect, "192.0.2.2", NoViolationObserved},
		{"possible_tcp_violation", `"type":"network.tcp.deny","parameters":{"destinations":[{"cidr":"192.0.2.1/32"}]}`, correlate.TCPConnect, "192.0.2.1", Inconclusive},
		{"benign_file", `"type":"file.write_intent.deny","parameters":{"directories":["/protected"]}`, correlate.FileWriteIntent, "/build/output", NoViolationObserved},
		{"possible_file_violation", `"type":"file.write_intent.deny","parameters":{"directories":["/protected"]}`, correlate.FileWriteIntent, "/protected/key", Inconclusive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, q := relevanceFixture()
			q.Sensors = []correlate.EventKind{correlate.ProcessExec, tc.kind}
			if tc.kind == correlate.ProcessExec {
				q.Sensors = q.Sensors[:1]
			}
			e := correlate.Event{Kind: tc.kind, At: c.Events[0].At, Source: "TETRAGON", ExecID: "unknown", Binary: tc.value, FilePath: tc.value, WriteMask: 2, DestinationAddress: tc.value, DestinationPort: 443}
			c.Events = append(c.Events, e)
			s := produceRuntime(t, c, &q, "runner", false)
			p, err := policy.Decode([]byte(`{"schema_version":1,"id":"p","version":"1","rules":[{"id":"rule",` + tc.rule + `}]}`))
			if err != nil {
				t.Fatal(err)
			}
			a, err := Assess(t.Context(), Sources{Runtime: s}, Checks{}, q, p)
			if err != nil || a.Status != tc.want || len(a.Rules[0].Findings) != 0 {
				t.Fatalf("unknown identity treated as finding or hidden: %+v %v", a, err)
			}
			wantCount := uint64(0)
			if tc.kind == correlate.ProcessExec {
				wantCount = 1
			}
			if a.Rules[0].Evaluated != wantCount {
				t.Fatal("unattributed candidate counted as job observation")
			}
		})
	}
}

func TestRuntimeUncertaintyContextBinding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*runtimeRecord)
	}{
		{"missing_context", func(r *runtimeRecord) { r.Uncertainty = nil }},
		{"legacy_with_context", func(r *runtimeRecord) { r.Version = "runtime-evidence/v1" }},
		{"future_version", func(r *runtimeRecord) { r.Version = "runtime-evidence/v3" }},
		{"window_substitution", func(r *runtimeRecord) { r.Uncertainty.Window.Until = r.Uncertainty.Window.Until.Add(time.Second) }},
		{"job_substitution", func(r *runtimeRecord) { r.Uncertainty.Jobs[0].Build.JobID = "999" }},
		{"duplicate_job", func(r *runtimeRecord) { r.Uncertainty.Jobs = append(r.Uncertainty.Jobs, r.Uncertainty.Jobs[0]) }},
		{"null_metadata", func(r *runtimeRecord) { r.Uncertainty.Jobs[0].Metadata = nil }},
		{"invalid_role", func(r *runtimeRecord) {
			r.Uncertainty.Jobs[0].Metadata = []correlate.RoleGap{{Role: "INVALID", Code: evidence.ScopeMetadataUnavailable}}
		}},
		{"invented_gap", func(r *runtimeRecord) { r.Uncertainty.CaptureGaps = []evidence.Gap{{Code: evidence.TruncatedRecord}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, q := relevanceFixture()
			// A known raw gap isolates invalid-role rejection from gap binding.
			c.Gaps = []evidence.Gap{{Code: evidence.ScopeMetadataUnavailable}}
			s := produceRuntime(t, c, &q, "runner", false)
			var r runtimeRecord
			if err := json.Unmarshal(s["runtime"], &r); err != nil {
				t.Fatal(err)
			}
			if validateRuntimeRecord(r) != nil {
				t.Fatal("context fixture invalid before mutation")
			}
			tc.change(&r)
			data, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			s["runtime"] = data
			m, err := v1.DecodeEvidenceManifest(s[q.EvidenceRef.ID])
			if err != nil {
				t.Fatal(err)
			}
			m.Payload.Reference = testReference("runtime", data)
			encoded, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			s[q.EvidenceRef.ID] = encoded
			ref := testReference(q.EvidenceRef.ID, encoded)
			q.EvidenceRef = &ref
			a, err := Assess(t.Context(), Sources{Runtime: s}, Checks{}, q, runtimeDenyPolicy(t))
			if err != nil || a.Status != AssessmentError || !slices.Contains(a.Rules[0].Reasons, "RUNTIME_OBJECT_INVALID_BINDING") {
				t.Fatalf("inconsistent context accepted: %+v %v", a, err)
			}
		})
	}
}

// This opt-in replay reads owner-private originals; no lab identifiers or raw
// evidence become committed fixtures. It runs only local acquisition/evaluation.
func TestRetainedV06RuntimeReplay(t *testing.T) {
	root := os.Getenv("RABIV_V06_REPLAY_ROOT")
	if root == "" {
		t.Skip("explicit path to verified local V06 originals required")
	}
	input, err := os.ReadFile(filepath.Join(root, "REPLAY-INPUT.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Request Request `json:"request"`
		Runner  string  `json:"runner"`
		Policy  string  `json:"policy"`
	}
	if err = json.Unmarshal(input, &fixture); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "originals", "capture.json"))
	if err != nil {
		t.Fatal(err)
	}
	captureHash := acquire.Hash(data)
	capture, err := correlate.DecodeCapture(data, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(filepath.Join(root, "originals", "runtime.json"))
	if err != nil {
		t.Fatal(err)
	}
	var original runtimeRecord
	if err = json.Unmarshal(data, &original); err != nil || validateRuntimeRecord(original) != nil || original.CaptureRef.Digest != captureHash {
		t.Fatal("original evidence invalid or different capture", err)
	}
	pinned, err := policy.Decode([]byte(fixture.Policy))
	if err != nil {
		t.Fatal(err)
	}
	q := fixture.Request
	source := produceRuntime(t, capture, &q, fixture.Runner, false)
	var replay runtimeRecord
	if err = json.Unmarshal(source["runtime"], &replay); err != nil || !reflect.DeepEqual(original.Result, replay.Result) {
		t.Fatal("replay changed attribution or process linkage", err)
	}
	a, err := Assess(t.Context(), Sources{Runtime: source}, Checks{}, q, pinned)
	if err != nil || a.RuntimeStatus != NoViolationObserved || a.Rules[0].Evaluated != 9 || len(a.Rules[0].Findings) != 0 {
		t.Fatalf("V06 runtime replay status=%s problems=%+v rules=%+v err=%v", a.RuntimeStatus, a.Problems, a.Rules, err)
	}
	t.Logf("local replay: %d events preserved, runtime=%s, coverage=%s; static/live acceptance not executed", len(replay.Result.Events), a.RuntimeStatus, a.Runtime.Coverage)
}

func TestPreparedNormalLabClaim(t *testing.T) {
	root := os.Getenv("RABIV_V06_REPLAY_ROOT")
	if root == "" {
		t.Skip("explicit path to prepared local lab inputs required")
	}
	subject, err := os.ReadFile(filepath.Join(root, "NORMAL-SUBJECT.bin"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "NORMAL-LAB-PROVENANCE.json"))
	if err != nil {
		t.Fatal(err)
	}
	inspection := provadapter.Parser{}.Inspect(raw, testReference("lab-claim", raw))
	if inspection.Validate() != nil || !inspection.Complete || inspection.Claim == nil || inspection.Claim.OriginStatus != "UNAUTHENTICATED" || len(inspection.Claim.Subjects) != 1 || inspection.Claim.Subjects[0].Digest != acquire.Hash(subject) {
		t.Fatalf("prepared CI claim failed supported-profile/digest check: %+v", inspection)
	}
	t.Log("prepared CI shell output: supported profile and actual local subject digest; unauthenticated lab claim, no real CI or SBOM generation tested")
}
