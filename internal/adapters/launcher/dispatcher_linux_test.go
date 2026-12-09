package launcher

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
)

func registeredFixture() (monitor.Config, acquire.DiscoveredJob) {
	c := monitor.Config{GitLab: monitor.GitLabConfig{Instance: "https://gitlab.example", ProjectID: "9", RunnerID: "12", RunnerSystemID: "s_runner"}}
	j := acquire.DiscoveredJob{Build: build.Context{Identity: build.Identity{Provider: build.GitLab, Instance: c.GitLab.Instance, ProjectID: "9", JobID: "21"}, PipelineID: "37", Source: &build.SourceRevision{RepositoryURI: c.GitLab.Instance + "/project", CommitSHA: strings.Repeat("a", 40)}}, Name: "build", Status: "pending"}
	return c, j
}

func TestBatchBindingFailureCannotAdmitAnEarlierReference(t *testing.T) {
	_, info := registeredFixture()
	other := info
	other.Build.Identity.JobID = "22"
	j, k := &jobState{handle: "a"}, &jobState{handle: "b"}
	d := &Dispatcher{jobs: map[string]*jobState{"a": j, "b": k}}
	ack := BatchACK{Results: []collect.ProducedEvidence{{Build: info.Build.Identity, Reference: &artifact.ObjectReference{ID: "evidence-a", Digest: acquire.Hash([]byte("evidence"))}}, {Build: other.Build.Identity, Reference: &artifact.ObjectReference{ID: "evidence-foreign", Digest: acquire.Hash([]byte("other"))}}}}
	r := d.acceptBatch(ack, map[build.Identity]*jobState{info.Build.Identity: j, other.Build.Identity: k}, nil)
	if r.State != "FAILED" || j.evidence != nil || k.evidence != nil {
		t.Fatal("partially accepted invalid batch")
	}
}

func TestExcludedHistoryDoesNotAllocateAJobLayout(t *testing.T) {
	c, info := registeredFixture()
	now := time.Now().UTC()
	finish := now.Add(-time.Minute)
	info.FinishedAt = &finish
	d := &Dispatcher{config: c, start: now, jobs: map[string]*jobState{}, identities: map[build.Identity]string{}}
	r, err := d.register(info)
	if err != nil || r.Handle != "" || r.Binding != "EXCLUDED_WINDOW" || len(d.jobs) != 0 {
		t.Fatalf("history registration: %+v %v", r, err)
	}
}

func TestForeignSessionRejectedBeforeRoleExecution(t *testing.T) {
	d := &Dispatcher{opened: true, layout: Layout{ID: "session"}}
	r := d.Execute(context.Background(), monitor.Request{Version: monitor.ControlVersion, ID: "r", Operation: monitor.Assess, Session: "foreign", Job: "job"}, nil)
	if r.State != "FAILED" || r.Code != "INVALID_SESSION" {
		t.Fatal("foreign session entered a role")
	}
}

func TestRunnerBindingResolvesFromObservedMetadataWithoutInventedTime(t *testing.T) {
	c, info := registeredFixture()
	j := jobState{info: info, binding: "UNRESOLVED_RUNNER", codes: []string{"UNRESOLVED_RUNNER"}}
	info.RunnerID, info.RunnerSystemID = c.GitLab.RunnerID, c.GitLab.RunnerSystemID
	j.refresh(info, c)
	if j.binding != "MATCHED" || j.info.StartedAt != nil || len(j.codes) != 1 || j.codes[0] != "RUNNER_BINDING_RESOLVED" {
		t.Fatalf("metadata resolution: %+v", j)
	}
	info.RunnerSystemID = "different"
	j.refresh(info, c)
	if j.binding == "MATCHED" {
		t.Fatal("kept old confidence after runner mismatch")
	}
}

func TestFinishedSessionCannotAdmitAQueuedJobOperation(t *testing.T) {
	c, info := registeredFixture()
	d := &Dispatcher{config: c, opened: true, finished: true, jobs: map[string]*jobState{"job": {handle: "job", info: info}}}
	r := d.jobOperation(context.Background(), monitor.Request{Operation: monitor.Assess, Job: "job"})
	if r.State != "FAILED" || d.jobs["job"].busy {
		t.Fatal("operation raced past session closure")
	}
}

func TestResourceRejectionDoesNotConsumeTargetBudget(t *testing.T) {
	c, info := registeredFixture()
	c.Limits = monitor.Limits{MaxJobs: 128, MaxStoreBytes: 1 << 30}
	c.Selections = []monitor.JobSelection{{Job: info.Name, Subjects: []string{"dist/*.bin"}}}
	d := &Dispatcher{config: c, jobs: map[string]*jobState{}, reserved: 1 << 30}
	before := d.contextBudget
	if _, err := d.admit(info); err == nil {
		t.Fatal("accepted unsupported storage envelope")
	}
	if d.contextBudget != before {
		t.Fatal("rejected admission changed incremental target budget")
	}
}

func TestAdmissionExhaustionPageStillRefreshesRegisteredJobs(t *testing.T) {
	c, info := registeredFixture()
	c.Capture = monitor.CaptureConfig{MaxBytes: 64 << 20, CheckpointSeconds: 8}
	c.Limits = monitor.Limits{MaxJobs: 32, MaxOperations: 4096, MaxStoreBytes: 64 << 30}
	c.Selections = []monitor.JobSelection{{Job: info.Name, Subjects: []string{"dist/*.bin"}}}
	d := &Dispatcher{config: c, reserved: initialReservation(c), jobs: map[string]*jobState{}, identities: map[build.Identity]string{}}
	for i := range 4 {
		info.Build.Identity.JobID = fmt.Sprint(21 + i)
		admission, err := d.admit(info)
		if err != nil {
			t.Fatal("supported job reservation failed", err)
		}
		handle := fmt.Sprint("job", i)
		d.contextBudget, d.reserved, d.batchBytes = admission.targets, d.reserved+admission.storage, admission.batchBytes
		d.jobs[handle] = &jobState{handle: handle, info: info, binding: "UNRESOLVED_RUNNER", codes: []string{"UNRESOLVED_RUNNER"}}
		d.identities[info.Build.Identity] = handle
	}
	updated := d.jobs["job0"].info
	updated.Status, updated.RunnerID, updated.RunnerSystemID = "success", c.GitLab.RunnerID, c.GitLab.RunnerSystemID
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(time.Minute)
	updated.StartedAt, updated.FinishedAt = &start, &end
	info.Build.Identity.JobID = "25"
	reserved, targets, batchBytes := d.reserved, d.contextBudget, d.batchBytes
	r := d.registerPage(FetchACK{Page: &acquire.DiscoveryPage{Jobs: []acquire.DiscoveredJob{info, updated}, NextPage: 2}}, 1)
	if r.State != "PARTIAL" || r.Code != "RESOURCE_EXHAUSTED" || r.NextPage != 2 || len(r.Jobs) != 2 {
		t.Fatalf("admission failure lost the valid page projection: %+v", r)
	}
	if r.Jobs[0].Handle != "" || r.Jobs[0].Binding != "RESOURCE_EXHAUSTED" || r.Jobs[0].Metadata.Build != info.Build {
		t.Fatalf("rejected job was admitted or lost its identity: %+v", r.Jobs[0])
	}
	if r.Jobs[1].Handle != "job0" || r.Jobs[1].Binding != "MATCHED" || r.Jobs[1].Metadata != updated || d.jobs["job0"].info != updated || d.checkpointJobRevision != 1 {
		t.Fatalf("admitted job metadata did not refresh after a rejected row: %+v", r.Jobs[1])
	}
	if d.reserved != reserved || d.contextBudget != targets || d.batchBytes != batchBytes || len(d.jobs) != 4 || len(d.identities) != 4 || d.fatal {
		t.Fatal("partial admission consumed new capacity, changed known jobs or poisoned the session")
	}
}

func TestBatchACKReservationBoundsMaximumAdmittedJobs(t *testing.T) {
	c, info := registeredFixture()
	c.Limits.MaxJobs = 1024
	c.Limits.MaxStoreBytes = 1 << 40
	d := &Dispatcher{config: c, jobs: map[string]*jobState{}}
	ack := BatchACK{}
	for i := range 1024 {
		info.Build.Identity.JobID = strings.Repeat("1", 750) + fmt.Sprint(i)
		a, err := d.admit(info)
		if err != nil {
			break
		}
		d.contextBudget, d.batchBytes = a.targets, a.batchBytes
		d.jobs[fmt.Sprint(i)] = &jobState{}
		ack.Results = append(ack.Results, collect.ProducedEvidence{Build: info.Build.Identity, Reference: &artifact.ObjectReference{ID: strings.Repeat("x", 80), Digest: acquire.Hash(nil)}, Code: strings.Repeat("x", 64)})
	}
	b, err := json.Marshal(ack)
	if err != nil || len(b) > monitor.MaxReplyBytes || len(ack.Results) == 0 || len(ack.Results) == 1024 {
		t.Fatalf("invalid reservation: jobs=%d bytes=%d err=%v", len(ack.Results), len(b), err)
	}
	t.Logf("admitted=%d encoded=%d reserved=%d", len(ack.Results), len(b), d.batchBytes+4096)
}

func TestHelperRejectsWorkBeyondConfiguredInflight(t *testing.T) {
	c, info := registeredFixture()
	c.MaxInflight = 1
	d := &Dispatcher{opened: true, config: c, jobsBusy: 1, jobs: map[string]*jobState{"job": {handle: "job", info: info}}}
	r := d.jobOperation(context.Background(), monitor.Request{Operation: monitor.Assess, Job: "job"})
	if r.State != "FAILED" || d.jobs["job"].busy {
		t.Fatal("helper exceeded role concurrency")
	}
}
