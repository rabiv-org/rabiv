package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
)

func reportFixture() (acquire.DiscoveredJob, verify.Assessment) {
	b := build.Context{Identity: build.Identity{Provider: build.GitLab, Instance: "https://gitlab.example", ProjectID: "9", JobID: "21"}, PipelineID: "37", Source: &build.SourceRevision{RepositoryURI: "https://gitlab.example/team/project", CommitSHA: strings.Repeat("a", 40)}}
	j := acquire.DiscoveredJob{Build: b, Name: "build-linux", Status: "success"}
	a := verify.Assessment{SchemaVersion: "assessment/v1", SessionID: "session", AssessmentID: "assessment", WorkflowID: "workflow", Build: b, Status: verify.NoViolationObserved}
	return j, a
}

func TestReportRetainsCoreStatusAndOperationalFailures(t *testing.T) {
	for _, tc := range []struct {
		core verify.Status
		code string
		want verify.Status
	}{
		{verify.Violation, "WORKER_FAILED", verify.Violation},
		{verify.NoViolationObserved, "WORKER_FAILED", verify.AssessmentError},
		{verify.NoViolationObserved, "UNRESOLVED_RUNNER", verify.Inconclusive},
	} {
		j, a := reportFixture()
		a.Status = tc.core
		r, err := NewJobReport(acquire.Hash([]byte("config")), j, a, []string{tc.code})
		if err != nil || r.Status != tc.want || r.Assessment.Status != tc.core {
			t.Fatalf("status: %+v %v", r, err)
		}
		b, _ := json.Marshal(r)
		if _, err := DecodeReport(b); err != nil {
			t.Fatalf("nullable core roundtrip: %v", err)
		}
	}
}

func TestReportStrictDecoderAndNoReleaseVerdict(t *testing.T) {
	j, a := reportFixture()
	r, err := NewJobReport(acquire.Hash([]byte("config")), j, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r)
	for _, bad := range []string{
		strings.Replace(string(b), `"version":"job-report/v1"`, `"version":"job-report/v2"`, 1),
		strings.Replace(string(b), `"version":"job-report/v1"`, `"version":"job-report/v1","command":"/bin/sh"`, 1),
		strings.Replace(string(b), `"name":"build-linux"`, `"Name":"build-linux"`, 1),
		strings.Replace(string(b), `"name":"build-linux"`, `"name":"build-linux","name":"other"`, 1),
		strings.ReplaceAll(string(b), "NO_VIOLATION_OBSERVED", "ALLOW"),
		string(b) + `{}`,
	} {
		if _, err := DecodeReport([]byte(bad)); err == nil {
			t.Fatalf("accepted invalid report: %s", bad)
		}
	}
}

func TestReportMetadataOverheadFitsExistingAssessmentCeiling(t *testing.T) {
	j, a := reportFixture()
	b, _ := json.Marshal(j.Build)
	j.Build.Source.Ref = strings.Repeat("r", int(correlate.MaxContextBytes)-len(b)-len(`,"ref":""`))
	a.Build = j.Build
	j.Name = strings.Repeat("\x00", 1024)
	j.Status = strings.Repeat("\x00", 64)
	j.RunnerID, j.RunnerSystemID = strings.Repeat("\x00", 128), strings.Repeat("\x00", 128)
	now := time.Now().UTC()
	j.CreatedAt, j.StartedAt, j.FinishedAt = &now, &now, &now
	codes := make([]string, 16)
	for i := range codes {
		codes[i] = "RESOURCE_EXHAUSTED"
	}
	r, err := NewJobReport(acquire.Hash([]byte("config")), j, a, codes)
	if err != nil {
		t.Fatal(err)
	}
	core, _ := json.Marshal(a)
	whole, _ := json.Marshal(r)
	const extraBound = correlate.MaxContextBytes + 12<<10
	if extra := len(whole) - len(core); int64(extra) > extraBound {
		t.Fatalf("wrapper overhead %d > %d", extra, extraBound)
	}
	// The accepted core encoder proof remains 1,683,556 bytes; this test reserves
	// all that space rather than treating the small sample core as its maximum.
	if 1683556+extraBound > MaxReportBytes {
		t.Fatal("inconsistent report envelope")
	}
}

type rejectedReportSink struct{ err error }

func (s rejectedReportSink) Put(context.Context, string, io.Reader, int64) (artifact.ObjectReference, error) {
	return artifact.ObjectReference{ID: "visible", Digest: acquire.Hash([]byte("bytes"))}, s.err
}

func TestReportCommitErrorReturnsNoACKAndUnblocksEncoder(t *testing.T) {
	j, a := reportFixture()
	r, err := NewJobReport(acquire.Hash([]byte("config")), j, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("commit uncertain")
	done := make(chan error, 1)
	go func() {
		ref, err := PutReport(context.Background(), rejectedReportSink{injected}, "report", r)
		if ref != (artifact.ObjectReference{}) {
			t.Error("returned ACK after commit error")
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, injected) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("encoder blocked after sink failure")
	}
}
