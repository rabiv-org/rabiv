package launcher

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	provadapter "github.com/rabiv-org/rabiv/internal/adapters/provenance"
	"github.com/rabiv-org/rabiv/internal/adapters/syft"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

func policyFixture() (policy.Pinned, error) {
	return policy.Decode([]byte(`{"schema_version":1,"id":"policy","version":"1","rules":[{"id":"deny","type":"process.deny","parameters":{"executables":["/bin/blocked"]}}]}`))
}

type deadlineObjects struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newDeadlineObjects() *deadlineObjects { return &deadlineObjects{data: map[string][]byte{}} }
func (s *deadlineObjects) Put(ctx context.Context, id string, r io.Reader, limit int64) (artifact.ObjectReference, error) {
	b, err := acquire.ReadLimit(r, limit)
	if err != nil {
		return artifact.ObjectReference{}, err
	}
	if ctx.Err() != nil {
		return artifact.ObjectReference{}, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.data[id]; ok && !bytes.Equal(old, b) {
		return artifact.ObjectReference{}, errors.New("conflict")
	}
	s.data[id] = b
	return artifact.ObjectReference{ID: id, Digest: acquire.Hash(b)}, nil
}
func (s *deadlineObjects) Get(ctx context.Context, ref artifact.ObjectReference, limit int64) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.data[ref.ID]
	if !ok || int64(len(b)) > limit || acquire.Hash(b) != ref.Digest {
		return nil, errors.New("missing or corrupted object")
	}
	return bytes.Clone(b), nil
}

type deadlineCI struct {
	job     build.Context
	archive []byte
}

func (c deadlineCI) Job(context.Context, build.Identity) (build.Context, []byte, error) {
	b, err := json.Marshal(c.job)
	return c.job, b, err
}
func (c deadlineCI) Artifacts(context.Context, build.Identity) ([]byte, error) { return c.archive, nil }

// This exercises real control framing/cancellation, batch correlation/bindings,
// byte-backed manifests and genuine assessments. Acquisition and OS role execution
// are simulated; virtual time models 50 seconds of terminal cleanup, not Linux
// enforcement or real CI evidence.
type deadlineRoles struct {
	d                                                                *Dispatcher
	capture, metadata, workerInput, finalizerInput, runtime, reports *deadlineObjects
	polled                                                           chan struct{}
	once                                                             sync.Once
	slow                                                             monitor.Operation
	window                                                           evidence.ObservationWindow
	archive                                                          []byte
}

func (l *deadlineRoles) Execute(ctx context.Context, q monitor.Request, notify func(monitor.Reply)) monitor.Reply {
	r := l.execute(ctx, q, notify)
	if q.Session != "" {
		r.Session = q.Session
	}
	return r
}

func (l *deadlineRoles) execute(ctx context.Context, q monitor.Request, notify func(monitor.Reply)) monitor.Reply {
	switch q.Operation {
	case monitor.OpenSession:
		return monitor.Reply{State: "COMPLETED", Session: "session", ReportChannel: "reports", SummaryChannel: "summary"}
	case monitor.StartCapture:
		notify(monitor.Reply{State: "READY"})
		<-l.polled
		time.Sleep(2 * time.Second)
		id := strings.Repeat("b", 64)
		j := l.d.jobs["fast"].info
		capture := correlate.Capture{Version: "runtime-capture/v1", CaptureID: "capture", HostID: "host", BootID: "boot", Window: l.window, Containers: []correlate.Container{{ID: id, At: l.window.From, StartedAt: &l.window.From, FinishedAt: &l.window.Until, JobID: j.Build.Identity.JobID, ProjectID: j.Build.Identity.ProjectID, PipelineID: j.Build.PipelineID, CommitSHA: j.Build.Source.CommitSHA, RunnerSystemID: l.d.config.GitLab.RunnerSystemID, RawRole: "build"}}, Events: []correlate.Event{{Kind: correlate.ProcessExec, At: l.window.From.Add(time.Second / 2), Source: "TETRAGON", ContainerID: id[:23], ExecID: "exec", Binary: "/bin/blocked"}}, Gaps: []evidence.Gap{}, Diagnostics: []correlate.Diagnostic{}}
		ref, err := collect.StoreCapture(ctx, l.capture, capture, 1<<20)
		if err != nil {
			return fail("RUNTIME_FAILED")
		}
		l.d.captureRef = &ref
		return monitor.Reply{State: "COMPLETED", Reference: &ref}
	case monitor.Discover:
		l.once.Do(func() { close(l.polled); time.Sleep(2 * time.Second) })
		return monitor.Reply{State: "COMPLETED", Jobs: []monitor.RegisteredJob{{Handle: "fast", Metadata: l.d.jobs["fast"].info, Binding: "MATCHED"}, {Handle: "slow", Metadata: l.d.jobs["slow"].info, Binding: "MATCHED"}}}
	case monitor.FetchJob, monitor.ProcessArtifacts, monitor.Finalize, monitor.Assess:
		return l.job(ctx, q)
	case monitor.ProcessCapture:
		return l.correlate(ctx)
	case monitor.FinishSession:
		return l.d.finish(ctx)
	default:
		return fail("INVALID_REQUEST")
	}
}

func (l *deadlineRoles) job(ctx context.Context, q monitor.Request) monitor.Reply {
	l.d.mu.Lock()
	j := l.d.jobs[q.Job]
	if j.busy || l.d.processingBusy {
		l.d.mu.Unlock()
		return fail("BUSY")
	}
	j.busy = true
	l.d.jobsBusy++
	l.d.mu.Unlock()
	defer func() { l.d.mu.Lock(); j.busy = false; l.d.jobsBusy--; l.d.mu.Unlock() }()
	switch q.Operation {
	case monitor.FetchJob:
		channels := ingest.FetchChannels{Collector: l.metadata, Worker: l.workerInput, Finalizer: l.finalizerInput}
		var refs ingest.FetchRefs
		var err error
		ci := deadlineCI{job: j.info.Build, archive: l.archive}
		if l.d.config.SelectionFor(j.info.Name) == nil {
			refs.Collector, err = ingest.FetchMetadata(ctx, ci, channels.Collector, "fetch-"+q.Job, j.info.Build.Identity, time.Now().UTC(), time.Minute)
		} else {
			refs, err = ingest.FetchTo(ctx, ci, channels, "fetch-"+q.Job, j.info.Build.Identity, time.Now().UTC(), 1<<20, time.Minute)
		}
		if err != nil {
			return fail("FETCH_FAILED")
		}
		if l.slow == q.Operation && q.Job == "slow" {
			<-ctx.Done()
			time.Sleep(50 * time.Second)
		}
		l.d.mu.Lock()
		j.fetched = &FetchACK{State: "FINALIZED", Refs: &refs}
		if ctx.Err() != nil {
			j.note("FETCH_FAILED")
		}
		l.d.mu.Unlock()
		if ctx.Err() != nil {
			return monitor.Reply{State: "PARTIAL", Code: "FETCH_FAILED"}
		}
		return monitor.Reply{State: "COMPLETED"}
	case monitor.ProcessArtifacts:
		if l.slow == q.Operation && q.Job == "fast" {
			<-ctx.Done()
			time.Sleep(50 * time.Second)
			l.d.mu.Lock()
			j.note("WORKER_FAILED")
			l.d.mu.Unlock()
			return fail("WORKER_FAILED")
		}
		return monitor.Reply{State: "COMPLETED", Code: "NOT_APPLICABLE"}
	case monitor.Finalize:
		if l.d.config.SelectionFor(j.info.Name) != nil {
			return fail("FINALIZER_FAILED")
		}
		return monitor.Reply{State: "COMPLETED", Code: "NOT_APPLICABLE"}
	case monitor.Assess:
		in := l.d.assessmentInput(*j)
		a, err := verify.Assess(ctx, verify.Sources{Runtime: l.runtime, Static: l.finalizerInput}, verify.Checks{Provenance: provadapter.Parser{}.Inspect, SBOM: syft.Validate}, in.Request, l.d.pinned)
		if err != nil {
			return fail("ASSESSMENT_FAILED")
		}
		report, err := monitor.NewJobReport(in.ConfigDigest, j.info, a, in.OperationCodes)
		if err != nil {
			return fail("ASSESSMENT_FAILED")
		}
		ref, err := monitor.PutReport(ctx, l.reports, in.Request.AssessmentID, report)
		if err != nil {
			return fail("ASSESSMENT_FAILED")
		}
		return monitor.Reply{State: "COMPLETED", Reference: &ref}
	default:
		return fail("INVALID_REQUEST")
	}
}

func (l *deadlineRoles) correlate(ctx context.Context) monitor.Reply {
	l.d.mu.Lock()
	if l.d.busyLocked() {
		l.d.mu.Unlock()
		return fail("BUSY")
	}
	l.d.processingBusy = true
	defer func() { l.d.mu.Lock(); l.d.processingBusy = false; l.d.mu.Unlock() }()
	expected := map[build.Identity]*jobState{}
	targets := []collect.Target{}
	for _, j := range l.d.jobs {
		if j.fetched == nil {
			continue
		}
		raw, err := l.metadata.Get(ctx, j.fetched.Refs.Collector, 1<<20)
		if err != nil {
			l.d.mu.Unlock()
			return fail("INVALID_METADATA")
		}
		fetched, err := acquire.DecodeJob(raw)
		if err != nil {
			l.d.mu.Unlock()
			return fail("INVALID_METADATA")
		}
		expected[j.info.Build.Identity] = j
		targets = append(targets, collect.Target{Build: fetched.Build, WorkflowID: "workflow-" + j.handle, ManifestID: "evidence-" + j.handle})
	}
	l.d.mu.Unlock()
	out, err := collect.ProduceBatch(ctx, l.capture, l.runtime, collect.BatchRequest{Capture: *l.d.captureRef, Targets: targets, ID: "runtime", RunnerSystemID: l.d.config.GitLab.RunnerSystemID, HostID: "host", BootID: "boot", At: time.Now().UTC(), MaxCapture: 1 << 20})
	if err != nil {
		return fail("RUNTIME_FAILED")
	}
	return l.d.acceptBatch(BatchACK{Results: out}, expected, nil)
}

type deadlineReports struct {
	objects *deadlineObjects
	summary monitor.Summary
}

func (r *deadlineReports) Open(string, string, string) error { return nil }
func (r *deadlineReports) Read(ctx context.Context, ref artifact.ObjectReference) (monitor.JobReport, error) {
	b, err := r.objects.Get(ctx, ref, monitor.MaxReportBytes)
	if err != nil {
		return monitor.JobReport{}, err
	}
	return monitor.DecodeReport(b)
}
func (r *deadlineReports) PutSummary(ctx context.Context, s monitor.Summary) (artifact.ObjectReference, error) {
	r.summary = s
	b, err := json.Marshal(s)
	if err != nil {
		return artifact.ObjectReference{}, err
	}
	return r.objects.Put(ctx, "summary", bytes.NewReader(b), monitor.MaxReportBytes)
}

func TestSlowAcquisitionRetainsGenuineIndependentFinding(t *testing.T) {
	for _, slow := range []monitor.Operation{monitor.FetchJob, monitor.ProcessArtifacts} {
		t.Run(string(slow), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, job := registeredFixture()
				c.SchemaVersion = 1
				c.HostID = "host"
				c.Capture = monitor.CaptureConfig{DurationSeconds: 2, MaxBytes: 64 << 20, MaxRecords: 100000}
				c.PollSeconds = 1
				c.MaxInflight = 2
				c.RuntimeRoles = []build.ContainerRole{build.RoleBuild}
				c.PolicyPath = "/etc/rabiv/policy.json"
				c.Deployment = DefaultDeployment
				c.ReportDirectory = "/var/lib/rabiv/reports"
				c.Limits = c.Limits.Defaults()
				job.Status = "success"
				job.RunnerID = c.GitLab.RunnerID
				job.RunnerSystemID = c.GitLab.RunnerSystemID
				job.Name = "fast"
				window := evidence.ObservationWindow{From: time.Now().UTC(), Until: time.Now().UTC().Add(time.Second)}
				job.StartedAt = &window.From
				job.FinishedAt = &window.Until
				other := job
				other.Build.Identity.JobID = "22"
				other.Name = "slow"
				var archive bytes.Buffer
				z := zip.NewWriter(&archive)
				member, _ := z.Create("dist/app")
				_, _ = member.Write([]byte("synthetic subject"))
				if err := z.Close(); err != nil {
					t.Fatal(err)
				}
				if slow == monitor.ProcessArtifacts {
					c.Selections = []monitor.JobSelection{{Job: "fast", Subjects: []string{"dist/app"}}}
				}
				p, err := policyFixture()
				if err != nil {
					t.Fatal(err)
				}
				d := &Dispatcher{config: c, configBytes: []byte("config"), pinned: p, layout: Layout{ID: "session"}, manager: roleManager{bootID: "boot"}, deployment: Deployment{Sensors: []correlate.EventKind{correlate.ProcessExec}}, opened: true, jobs: map[string]*jobState{"fast": {handle: "fast", info: job, binding: "MATCHED"}, "slow": {handle: "slow", info: other, binding: "MATCHED"}}}
				roles := &deadlineRoles{d: d, capture: newDeadlineObjects(), metadata: newDeadlineObjects(), workerInput: newDeadlineObjects(), finalizerInput: newDeadlineObjects(), runtime: newDeadlineObjects(), reports: newDeadlineObjects(), polled: make(chan struct{}), slow: slow, window: window, archive: archive.Bytes()}
				a, b := net.Pipe()
				client := newClient(b)
				defer func() { _ = client.Close() }()
				server, stop := context.WithCancel(context.Background())
				defer stop()
				done := make(chan error, 1)
				go func() { done <- serve(server, a, false, 4096, 4, roles) }()
				reports := &deadlineReports{objects: roles.reports}
				engine := monitor.Engine{Config: c, ConfigDigest: acquire.Hash(d.configBytes), PolicyDigest: p.Reference().Digest, Control: client, Reports: reports}
				start := time.Now()
				s, ref, err := engine.Run(context.Background())
				if !errors.Is(err, monitor.ErrSession) || ref.ID != "summary" || time.Since(start) > 302*time.Second {
					t.Fatalf("unbounded/lost partial session: elapsed=%v summary=%+v err=%v", time.Since(start), s, err)
				}
				if !d.finished || d.busyLocked() || len(s.Codes) != 0 || s.CaptureRef == nil {
					t.Fatalf("terminal cleanup or committed capture lost: %+v", s)
				}
				var fast monitor.JobSummary
				for _, row := range s.Jobs {
					if row.Handle == "fast" {
						fast = row
					}
				}
				if fast.State != "ASSESSED" || fast.Status != verify.Violation || fast.Report == nil {
					t.Fatalf("independent finding lost: %+v", s)
				}
				report, err := reports.Read(context.Background(), *fast.Report)
				if err != nil {
					t.Fatal(err)
				}
				if report.Assessment.EvidenceRef == nil || len(report.Assessment.Rules) != 1 || len(report.Assessment.Rules[0].Findings) != 1 || report.Assessment.Rules[0].Findings[0].Value != "/bin/blocked" || report.Assessment.Runtime.Coverage != evidence.CoverageUnknown {
					t.Fatalf("not a verified, retained runtime finding: %+v", report.Assessment)
				}
				if slow == monitor.FetchJob {
					if d.jobs["slow"].fetched == nil || d.jobs["slow"].evidence == nil {
						t.Fatal("committed partial metadata/evidence reference discarded")
					}
					if !slices.Contains(s.Jobs[1].Codes, "FETCH_FAILED") || s.Jobs[1].State != "ASSESSED" || s.Jobs[1].Status != verify.AssessmentError || s.Jobs[1].Report == nil {
						t.Fatal("Fetch failure hidden or failed job assessment lost")
					}
					slowReport, err := reports.Read(context.Background(), *s.Jobs[1].Report)
					if err != nil || !slices.Contains(slowReport.OperationCodes, "FETCH_FAILED") || slowReport.Assessment.EvidenceRef == nil {
						t.Fatal("partial Fetch references/failure missing from report", err)
					}
				} else if report.Assessment.StaticStatus == verify.NoViolationObserved || !slices.Contains(report.OperationCodes, "WORKER_FAILED") || !slices.Contains(fast.Codes, "WORKER_FAILED") {
					t.Fatal("independent static failure hidden under VIOLATION")
				}
				_ = client.Close()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}
