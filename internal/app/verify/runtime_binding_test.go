package verify

import (
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
)

func runtimeBindingFixture(t *testing.T) (runtimeRecord, evidence.Bundle, Request) {
	t.Helper()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := at.Add(time.Minute)
	id := strings.Repeat("b", 64)
	job := build.Context{Identity: build.Identity{Provider: build.GitLab, Instance: "https://ci.example", ProjectID: "5", JobID: "7"}, PipelineID: "9", Source: &build.SourceRevision{RepositoryURI: "https://ci.example/project", CommitSHA: strings.Repeat("a", 40), Ref: "main"}}
	c := correlate.Capture{Version: "runtime-capture/v1", CaptureID: "capture", HostID: "host", BootID: "boot", Window: evidence.ObservationWindow{From: at, Until: end}, Gaps: []evidence.Gap{}, Diagnostics: []correlate.Diagnostic{}, Containers: []correlate.Container{{ID: id, At: at, StartedAt: &at, FinishedAt: &end, JobID: job.Identity.JobID, ProjectID: job.Identity.ProjectID, PipelineID: job.PipelineID, CommitSHA: job.Source.CommitSHA, RawRole: "build"}}, Events: []correlate.Event{{Kind: correlate.ProcessExec, At: at.Add(time.Second), Source: "TETRAGON", ContainerID: id[:17], ExecID: "exec", Binary: "/bin/tool"}}}
	r, err := correlate.Resolve(c, []build.Context{job})
	if err != nil {
		t.Fatal(err)
	}
	n := uint64(1)
	b := evidence.Bundle{Reference: testReference("runtime", nil), Scopes: []build.ExecutionScope{r.Scopes[0].Execution}, Observations: []evidence.ScopeObservation{{ScopeID: r.Scopes[0].Execution.ScopeID, EventSource: "TETRAGON", EventCount: &n}}, ObservationWindow: &c.Window, Coverage: evidence.ObservationCoverage{Status: evidence.CoverageUnknown}, EventLoss: evidence.EventLoss{Status: evidence.LossUnknown}, Gaps: []evidence.Gap{}}
	q := Request{Build: job, HostID: c.HostID, BootID: c.BootID}
	return runtimeRecord{Version: "runtime-evidence/v1", CaptureRef: testReference("capture", nil), Result: r}, b, q
}

func TestRuntimeManifestBindsActualDerivedScopeAndCounts(t *testing.T) {
	r, b, q := runtimeBindingFixture(t)
	if validateRuntimeRecord(r) != nil || b.Validate() != nil || bindRuntime(r, b, q) != nil {
		t.Fatal("fixture not accepted through genuine producer/consumer bindings")
	}
	for _, tc := range []struct {
		name   string
		change func(*runtimeRecord, *evidence.Bundle, *Request)
	}{
		{"wrong_project_same_job_id", func(r *runtimeRecord, _ *evidence.Bundle, _ *Request) { r.Result.Scopes[0].Build.ProjectID = "6" }},
		{"wrong_scope_metadata", func(_ *runtimeRecord, b *evidence.Bundle, _ *Request) { b.Scopes[0].RawRole = "service" }},
		{"missing_observation", func(_ *runtimeRecord, b *evidence.Bundle, _ *Request) { b.Observations = []evidence.ScopeObservation{} }},
		{"count_mismatch", func(_ *runtimeRecord, b *evidence.Bundle, _ *Request) {
			n := uint64(2)
			b.Observations[0].EventCount = &n
		}},
		{"source_mismatch", func(_ *runtimeRecord, b *evidence.Bundle, _ *Request) { b.Observations[0].EventSource = "OTHER" }},
		{"hidden_gap", func(r *runtimeRecord, _ *evidence.Bundle, _ *Request) {
			r.Result.Gaps = []evidence.Gap{{Code: evidence.TruncatedRecord}}
		}},
		{"invented_gap", func(_ *runtimeRecord, b *evidence.Bundle, _ *Request) {
			b.Gaps = []evidence.Gap{{Code: evidence.TruncatedRecord}}
		}},
		{"hidden_local_loss", func(r *runtimeRecord, _ *evidence.Bundle, _ *Request) {
			r.Result.Diagnostics = []correlate.Diagnostic{{Code: "LOCAL_CAPTURE_DROPPED_RECORDS", Count: 1}}
		}},
		{"hidden_source_loss", func(r *runtimeRecord, _ *evidence.Bundle, _ *Request) {
			n := uint64(1)
			r.Result.Events = append(r.Result.Events, correlate.AttributedEvent{Resolution: "SOURCE_REPORT", Event: correlate.Event{Kind: correlate.SourceLoss, Source: "TETRAGON", At: r.Result.Events[0].Event.At, LossCount: &n}})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, b, q := runtimeBindingFixture(t)
			tc.change(&r, &b, &q)
			if validateRuntimeRecord(r) != nil {
				t.Fatal("fault failed before targeted cross-record binding")
			}
			if bindRuntime(r, b, q) == nil {
				t.Fatal("cross-record contradiction accepted")
			}
		})
	}
}

func TestRuntimeLocalAndSourceLossCannotImplyExactCombinedTotal(t *testing.T) {
	r, b, q := runtimeBindingFixture(t)
	local, source := uint64(3), uint64(7)
	r.Result.Diagnostics = []correlate.Diagnostic{{Code: "LOCAL_CAPTURE_DROPPED_RECORDS", Count: local}}
	r.Result.Events = append(r.Result.Events, correlate.AttributedEvent{Resolution: "SOURCE_REPORT", Event: correlate.Event{Kind: correlate.SourceLoss, Source: "TETRAGON", At: r.Result.Events[0].Event.At, LossCount: &source}})
	b.EventLoss = evidence.EventLoss{Status: evidence.LossReported, Source: "CAPTURE_REPORTS"}
	if bindRuntime(r, b, q) != nil {
		t.Fatal("separate non-independent reports rejected")
	}
	b.EventLoss = evidence.EventLoss{Status: evidence.LossReported, Source: "LOCAL_CAPTURE_LIMIT", Count: &local}
	if bindRuntime(r, b, q) == nil {
		t.Fatal("local-only summary concealed a source loss report")
	}
}
