package verify

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

func checkpointBenchmarkFixture(b *testing.B, jobs, records, rules int, large bool) (assessmentSource, RuntimeCheckpointRequest, policy.Pinned) {
	b.Helper()
	c, base := relevanceFixture()
	c.Containers = nil
	c.Events = nil
	q := RuntimeCheckpointRequest{SessionID: "session", CheckpointID: "checkpoint", Sequence: 1, ConfigDigest: acquire.Hash([]byte("config")), HostID: c.HostID, BootID: c.BootID, Window: c.Window, RecordedAt: c.Window.Until, Roles: base.Roles, Sensors: base.Sensors}
	targets := []collect.Target{}
	for i := range jobs {
		job := base.Build
		job.Identity.JobID = fmt.Sprint(i + 1)
		job.PipelineID = fmt.Sprint(i + 10)
		start := base.JobWindow.From
		id := fmt.Sprintf("%016x%048x", i+1, i+1)
		c.Containers = append(c.Containers, correlate.Container{ID: id, At: start, StartedAt: &start, JobID: job.Identity.JobID, ProjectID: job.Identity.ProjectID, PipelineID: job.PipelineID, CommitSHA: job.Source.CommitSHA, RunnerSystemID: "runner", RawRole: "build"})
		handle := fmt.Sprint("job-", i)
		targets = append(targets, collect.Target{Build: job, WorkflowID: "workflow-" + handle, ManifestID: "manifest-" + handle})
		q.Targets = append(q.Targets, CheckpointTarget{Handle: handle, Binding: "MATCHED", Job: acquire.DiscoveredJob{Build: job, Name: "build", Status: "running", StartedAt: &start}})
	}
	path := "/bin/tool"
	if large {
		path = "/bin/" + strings.Repeat("x", 1024)
	}
	for i := range records - jobs {
		c.Events = append(c.Events, correlate.Event{Kind: correlate.ProcessExec, At: base.JobWindow.From, Source: "TETRAGON", ContainerID: c.Containers[i%jobs].ID[:17], ExecID: fmt.Sprint("exec-", i), Binary: path})
	}
	raw, err := json.Marshal(c)
	if err != nil || len(raw) > int(collect.MaxCheckpointCaptureBytes) {
		b.Fatalf("capture size=%d: %v", len(raw), err)
	}
	source := assessmentSource{c.CaptureID: raw}
	q.CaptureRef = artifact.ObjectReference{ID: c.CaptureID, Digest: acquire.Hash(raw)}
	q.RuntimeRef, err = collect.ProduceCheckpoint(b.Context(), source, source, collect.BatchRequest{Capture: q.CaptureRef, Targets: targets, ID: "runtime-checkpoint", RunnerSystemID: "runner", HostID: c.HostID, BootID: c.BootID, At: c.Window.Until, MaxCapture: collect.MaxCheckpointCaptureBytes})
	if err != nil {
		b.Fatal(err)
	}
	entries := []string{}
	for i := range 128 {
		entries = append(entries, fmt.Sprint("/bin/absent-", i))
	}
	definitions := []map[string]any{}
	for i := range rules {
		definitions = append(definitions, map[string]any{"id": fmt.Sprint("deny-", i), "type": "process.deny", "parameters": map[string]any{"executables": entries}})
	}
	raw, err = json.Marshal(map[string]any{"schema_version": 1, "id": "measurement", "version": "1", "rules": definitions})
	if err != nil {
		b.Fatal(err)
	}
	pinned, err := policy.Decode(raw)
	if err != nil {
		b.Fatal(err)
	}
	q.PolicyDigest = pinned.Reference().Digest
	b.SetBytes(int64(len(source[q.RuntimeRef.ID])))
	return source, q, pinned
}

// Local CPU/allocations only. Operational alert latency, capture concurrency,
// filesystem durability and target RSS require separately authorized evidence.
func BenchmarkRuntimeCheckpointEvaluation(b *testing.B) {
	for _, tc := range []struct {
		name                 string
		jobs, records, rules int
		large                bool
	}{
		{"representative-1job", 1, 2800, 5, false},
		{"representative-3jobs", 3, 2800, 5, false},
		{"boundary-3jobs-128rules", 3, 10000, 128, false},
		{"large-values-3jobs-128rules", 3, 10000, 128, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			source, q, pinned := checkpointBenchmarkFixture(b, tc.jobs, tc.records, tc.rules, tc.large)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if _, err := EvaluateRuntimeCheckpoint(b.Context(), source, q, pinned); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
