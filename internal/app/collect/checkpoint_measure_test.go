package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
)

// checkpointWorkload models accumulated observations for overlapping running
// jobs, with four roles per job and linked process/TCP/file/exit observations.
func checkpointWorkload(tb testing.TB, jobs, records int) (correlate.Capture, BatchRequest, *memory) {
	tb.Helper()
	at := time.Date(2026, 11, 30, 1, 0, 0, 0, time.UTC)
	c := correlate.Capture{Version: "runtime-capture/v1", CaptureID: "capture-prefix", HostID: "host", BootID: "boot", Window: evidence.ObservationWindow{From: at, Until: at.Add(time.Minute)}, Containers: []correlate.Container{}, Events: []correlate.Event{}, Gaps: []evidence.Gap{}, Diagnostics: []correlate.Diagnostic{}}
	q := BatchRequest{ID: "runtime-prefix", RunnerSystemID: "runner", HostID: c.HostID, BootID: c.BootID, At: c.Window.Until, MaxCapture: MaxCheckpointCaptureBytes}
	for j := range jobs {
		job, pipeline := fmt.Sprint(j+12), fmt.Sprint(j+91)
		q.Targets = append(q.Targets, Target{Build: build.Context{Identity: build.Identity{Provider: build.GitLab, Instance: "https://ci.example", ProjectID: "6", JobID: job}, PipelineID: pipeline, Source: &build.SourceRevision{RepositoryURI: "https://ci.example/team/project", CommitSHA: strings.Repeat("a", 40)}}, ManifestID: "manifest-" + job, WorkflowID: "workflow-" + job})
		for _, role := range []string{"build", "predefined", "service", "cache-init"} {
			id := len(c.Containers) + 1
			c.Containers = append(c.Containers, correlate.Container{ID: fmt.Sprintf("%016x%048x", id, id), At: at, StartedAt: &at, JobID: job, ProjectID: "6", PipelineID: pipeline, CommitSHA: strings.Repeat("a", 40), RunnerSystemID: q.RunnerSystemID, RawRole: role})
		}
	}
	for i := 0; i < records-len(c.Containers); i++ {
		container := c.Containers[(i/4)%len(c.Containers)]
		e := correlate.Event{At: at.Add(time.Second + time.Duration(i)*time.Millisecond), Source: "TETRAGON", ExecID: fmt.Sprintf("exec-%d", i/4), ContainerID: container.ID[:16+i%4], Binary: "/usr/bin/make"}
		switch i % 4 {
		case 0:
			e.Kind = correlate.ProcessExec
		case 1:
			e.Kind, e.DestinationAddress, e.DestinationPort = correlate.TCPConnect, "192.0.2.10", 443
		case 2:
			e.Kind, e.FilePath, e.WriteMask = correlate.FileWriteIntent, "/builds/project/dist/application", 1
		case 3:
			e.Kind = correlate.ProcessExit
		}
		c.Events = append(c.Events, e)
	}
	raw, err := json.Marshal(c)
	if err != nil || int64(len(raw)) > q.MaxCapture {
		tb.Fatalf("invalid workload encoding: bytes=%d err=%v", len(raw), err)
	}
	objects := &memory{data: map[string][]byte{c.CaptureID: raw}}
	q.Capture = artifact.ObjectReference{ID: c.CaptureID, Digest: acquire.Hash(raw)}
	return c, q, objects
}

func TestCheckpointRepresentativeAndBoundaryJobIsolation(t *testing.T) {
	for _, jobs := range []int{1, 3} {
		for _, records := range []int{2800, MaxCheckpointRecords} {
			t.Run(fmt.Sprintf("jobs%d-records%d", jobs, records), func(t *testing.T) {
				c, q, objects := checkpointWorkload(t, jobs, records)
				ref, err := ProduceCheckpoint(t.Context(), objects, objects, q)
				if err != nil {
					t.Fatal(err)
				}
				var output struct {
					Result      correlate.Result              `json:"result"`
					Uncertainty *correlate.UncertaintyContext `json:"uncertainty"`
				}
				if err := json.Unmarshal(objects.data[ref.ID], &output); err != nil || output.Uncertainty == nil || output.Uncertainty.Validate(output.Result) != nil {
					t.Fatalf("invalid correlated prefix: %v", err)
				}
				if len(output.Result.Events) != len(c.Events) || len(output.Result.Scopes) != len(c.Containers) {
					t.Fatalf("observation counts changed: scopes=%d events=%d", len(output.Result.Scopes), len(output.Result.Events))
				}
				scopeJobs := map[string]string{}
				for _, scope := range output.Result.Scopes {
					scopeJobs[scope.Execution.ScopeID] = scope.Build.JobID
				}
				for i, event := range output.Result.Events {
					job := c.Containers[(i/4)%len(c.Containers)].JobID
					if event.Resolution != "MATCHED" || event.JobID != job || scopeJobs[event.ScopeID] != job || !event.ProcessObserved {
						t.Fatalf("cross-job or unlinked observation %d: %+v", i, event)
					}
				}
				t.Logf("capture=%dB runtime=%dB scopes=%d events=%d", len(objects.data[q.Capture.ID]), len(objects.data[ref.ID]), len(output.Result.Scopes), len(output.Result.Events))
			})
		}
	}
}

func TestCheckpointCountOverflowCommitsNoOutput(t *testing.T) {
	for _, kind := range []string{"records", "diagnostics"} {
		t.Run(kind, func(t *testing.T) {
			c, q, objects := checkpointWorkload(t, 3, MaxCheckpointRecords)
			if kind == "records" {
				c.Events = append(c.Events, c.Events[0])
			} else {
				for range MaxCheckpointDiagnostics + 1 {
					c.Diagnostics = append(c.Diagnostics, correlate.Diagnostic{Code: "TETRAGON_RECORD_ERROR", Count: 1})
				}
			}
			raw, err := json.Marshal(c)
			if err != nil || int64(len(raw)) > MaxCheckpointCaptureBytes {
				t.Fatalf("overflow fixture exceeded byte envelope: %v", err)
			}
			objects.data[q.Capture.ID] = raw
			q.Capture.Digest = acquire.Hash(raw)
			ref, err := ProduceCheckpoint(t.Context(), objects, objects, q)
			if !errors.Is(err, correlate.ErrEnvelope) || ref.ID != "" || len(objects.data) != 1 {
				t.Fatalf("overflow committed output: ref=%+v objects=%d err=%v", ref, len(objects.data), err)
			}
		})
	}
}

// Benchmarks measure local decode/correlation/serialization and memory-sink
// allocation cost. They do not model fsync latency, Tetragon delivery, peak RSS,
// policy evaluation, or concurrent systemd roles.
func BenchmarkCheckpointProduction(b *testing.B) {
	for _, jobs := range []int{1, 3} {
		for _, records := range []int{2800, MaxCheckpointRecords} {
			b.Run(fmt.Sprintf("jobs%d-records%d", jobs, records), func(b *testing.B) {
				_, q, objects := checkpointWorkload(b, jobs, records)
				b.SetBytes(int64(len(objects.data[q.Capture.ID])))
				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					if _, err := ProduceCheckpoint(context.Background(), objects, objects, q); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
