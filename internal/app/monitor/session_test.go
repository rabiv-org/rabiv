package monitor

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

type sessionControl struct {
	mu                            sync.Mutex
	ready, polled, stop           chan struct{}
	readyOnce, pollOnce, stopOnce sync.Once
	job                           RegisteredJob
	operations                    []Operation
	fail                          Operation
	cancelMode                    bool
}

func (s *sessionControl) Close() error { return nil }
func (s *sessionControl) Execute(ctx context.Context, q Request, notify func(Reply)) (Reply, error) {
	s.mu.Lock()
	s.operations = append(s.operations, q.Operation)
	s.mu.Unlock()
	if q.Operation == s.fail {
		return Reply{State: "FAILED"}, nil
	}
	r := Reply{State: "COMPLETED", Session: "session"}
	switch q.Operation {
	case OpenSession:
		r.ReportChannel = "assessments"
		r.SummaryChannel = "summary"
	case StartCapture:
		s.readyOnce.Do(func() { close(s.ready) })
		notify(Reply{State: "READY"})
		wait := s.polled
		if s.cancelMode {
			wait = s.stop
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return Reply{}, ctx.Err()
		}
		r.Reference = &artifact.ObjectReference{ID: "capture", Digest: acquire.Hash([]byte("capture"))}
	case Discover:
		select {
		case <-s.ready:
		default:
			return Reply{}, errors.New("discovery before readiness")
		}
		r.Jobs = []RegisteredJob{s.job}
		s.pollOnce.Do(func() { close(s.polled) })
	case Cancel:
		s.stopOnce.Do(func() { close(s.stop) })
	case Assess:
		r.Reference = &artifact.ObjectReference{ID: "assessment", Digest: acquire.Hash([]byte("report"))}
	}
	return r, nil
}

type sessionReports struct {
	report  JobReport
	summary Summary
	fail    bool
}

func (s *sessionReports) Open(string, string, string) error { return nil }
func (s *sessionReports) Read(context.Context, artifact.ObjectReference) (JobReport, error) {
	return s.report, nil
}
func (s *sessionReports) PutSummary(_ context.Context, value Summary) (artifact.ObjectReference, error) {
	s.summary = value
	if s.fail {
		return artifact.ObjectReference{}, errors.New("commit uncertain")
	}
	return artifact.ObjectReference{ID: "summary", Digest: acquire.Hash([]byte("summary"))}, nil
}

func engineFixture(t *testing.T) (Engine, *sessionControl, *sessionReports) {
	t.Helper()
	j, a := reportFixture()
	a.Policy = policy.Reference{ID: "policy", Version: "1", Digest: acquire.Hash([]byte("policy"))}
	config := testConfig()
	config.PollSeconds = 1
	config.Limits.FinalizationSeconds = 1
	hash := acquire.Hash([]byte("config"))
	report, err := NewJobReport(hash, j, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &sessionControl{ready: make(chan struct{}), polled: make(chan struct{}), stop: make(chan struct{}), job: RegisteredJob{Handle: "job", Metadata: j, Binding: "MATCHED"}}
	r := &sessionReports{report: report}
	return Engine{Config: config, ConfigDigest: hash, PolicyDigest: a.Policy.Digest, Control: c, Reports: r}, c, r
}

func TestEngineCaptureBeforeDiscoveryAndUsesRealReportStatus(t *testing.T) {
	e, c, reports := engineFixture(t)
	reports.report.Assessment.Status = verify.Violation
	reports.report.Status = verify.Violation
	s, ref, err := e.Run(context.Background())
	if err != nil || ref.ID != "summary" || s.ProvisionalAlerts || len(s.Jobs) != 1 || s.Jobs[0].Status != verify.Violation || s.Jobs[0].State != "ASSESSED" {
		t.Fatalf("session: %+v %v", s, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	positions := map[Operation]int{}
	for i, op := range c.operations {
		positions[op] = i
	}
	if positions[StartCapture] >= positions[Discover] || positions[ProcessCapture] >= positions[Assess] || positions[Assess] >= positions[FinishSession] {
		t.Fatalf("operation order: %v", c.operations)
	}
}

func TestEngineCancellationRetainsCaptureACKAndFinalReports(t *testing.T) {
	e, c, _ := engineFixture(t)
	c.cancelMode = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-c.polled; cancel() }()
	s, ref, err := e.Run(ctx)
	if !errors.Is(err, ErrSession) || !s.Interrupted || s.CaptureRef == nil || ref.ID != "summary" || len(s.Jobs) != 1 || s.Jobs[0].State != "ASSESSED" {
		t.Fatalf("partial session: %+v %v", s, err)
	}
}

func TestEngineRejectsSubstitutedReportAndRetainsAcquisitionFailure(t *testing.T) {
	for _, bad := range []string{"binding", "fetch", "commit"} {
		t.Run(bad, func(t *testing.T) {
			e, c, reports := engineFixture(t)
			switch bad {
			case "binding":
				reports.report.Assessment.SessionID = "foreign"
			case "fetch":
				c.fail = FetchJob
			case "commit":
				reports.fail = true
			}
			s, ref, err := e.Run(context.Background())
			if err == nil {
				t.Fatal("claimed complete session")
			}
			if bad == "commit" && ref != (artifact.ObjectReference{}) {
				t.Fatal("ACK after failed commit")
			}
			if bad != "commit" && (len(s.Jobs) != 1 || len(s.Jobs[0].Codes) == 0) {
				t.Fatalf("missing failure cause: %+v", s)
			}
		})
	}
}

func TestEngineExcludedDetailsAreBoundedAndExplicit(t *testing.T) {
	_, c, _ := engineFixture(t)
	s := sessionState{}
	for i := range 140 {
		j := c.job
		j.Handle = ""
		j.Binding = "RESOURCE_EXHAUSTED"
		j.Metadata.Build.Identity.JobID = time.Unix(int64(i), 0).UTC().Format("20060102150405")
		s.exclude(j)
	}
	if len(s.summary.Excluded) != 128 || !s.summary.ExcludedTruncated || !s.summary.DiscoveryIncomplete || s.summary.ExcludedObservations != 140 {
		t.Fatalf("unbounded/silent exclusions: %+v", s.summary)
	}
}
