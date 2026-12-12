package report

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/adapters/storage/input"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
)

// Same-UID functional fixtures exercise real descriptor reads, not cross-UID DAC.
func browserFixture(t *testing.T) (*Browser, string, monitor.Summary) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	u, g := os.Getuid(), os.Getgid()
	b := &Browser{root: f, cfg: BrowseConfig{Root: root, ControllerUID: u, ControllerGID: g, VerifierUID: u, VerifierGID: g, OperatorUID: u, OperatorGID: g, ReportGID: g}, adminUID: u, adminGID: g}
	sid := "session"
	for _, channel := range []string{"summary", "assessments"} {
		base := filepath.Join(root, sid, channel)
		if err := os.MkdirAll(filepath.Join(base, "committed"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(base, "committed"), 0750|os.ModeSetgid); err != nil {
			t.Fatal(err)
		}
		c := input.Config{RootDir: base, WriterUID: u, WriterGID: g, ReaderUID: u, ReaderPrimaryGID: g, ReaderGID: g}
		raw, _ := json.Marshal(c)
		if err := os.WriteFile(filepath.Join(root, sid, channel+".json"), raw, 0444); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ctx := build.Context{Identity: build.Identity{Provider: build.GitLab, Instance: "https://gitlab.example", ProjectID: "1", JobID: "21"}, PipelineID: "37", Source: &build.SourceRevision{RepositoryURI: "https://gitlab.example/p", CommitSHA: strings.Repeat("a", 40)}}
	r := monitor.JobReport{Version: "job-report/v1", ConfigDigest: acquire.Hash(nil), Job: acquire.DiscoveredJob{Build: ctx, Name: "normal", Status: "success"}, Assessment: verify.Assessment{SchemaVersion: "assessment/v1", SessionID: sid, AssessmentID: "assessment-job", WorkflowID: "workflow-job", Build: ctx, Status: verify.NoViolationObserved}, Status: verify.NoViolationObserved}
	r.Assessment.Policy.Digest = acquire.Hash(nil)
	data, _ := json.Marshal(r)
	ref := &artifact.ObjectReference{ID: "assessment-job", Digest: acquire.Hash(data)}
	if err := os.WriteFile(filepath.Join(root, sid, "assessments/committed/object-assessment-job"), data, 0440); err != nil {
		t.Fatal(err)
	}
	s := monitor.Summary{Version: "session-report/v1", SessionID: sid, ConfigDigest: r.ConfigDigest, PolicyDigest: r.Assessment.Policy.Digest, StartedAt: at, FinishedAt: at.Add(time.Minute), Jobs: []monitor.JobSummary{{Handle: "job", JobID: "21", Binding: "MATCHED", State: "ASSESSED", Status: r.Status, Report: ref}}}
	raw, _ := json.Marshal(s)
	path := filepath.Join(root, sid, "summary/committed/object-summary-"+sid)
	if err := os.WriteFile(path, raw, 0440); err != nil {
		t.Fatal(err)
	}
	return b, path, s
}

func TestBrowserExactBytesBindingsAndReadOnlyScope(t *testing.T) {
	b, path, s := browserFixture(t)
	raw, _ := os.ReadFile(path)
	ref := &artifact.ObjectReference{ID: "summary-session", Digest: acquire.Hash(raw)}
	record, err := b.Summary(t.Context(), s.SessionID, ref)
	if err != nil || string(record.Bytes) != string(raw) || !record.Pinned {
		t.Fatal("summary read", err)
	}
	job, err := b.Job(t.Context(), record, "21")
	if err != nil || job.Value.Status != verify.NoViolationObserved {
		t.Fatal("job read", err)
	}
	h, err := b.List(t.Context(), 20)
	if err != nil || len(h.Sessions) != 1 || !h.Sessions[0].Complete || h.Partial {
		t.Fatalf("history: %+v %v", h, err)
	}
	ref.Digest = acquire.Hash([]byte("wrong"))
	if _, err := b.Summary(t.Context(), s.SessionID, ref); !errors.Is(err, presentation.ErrInvalid) {
		t.Fatal("accepted wrong digest", err)
	}
	for _, id := range []string{"..", "../session", "session/summary"} {
		if _, err := b.Summary(t.Context(), id, nil); !errors.Is(err, presentation.ErrInvalid) {
			t.Fatal("accepted traversal", err)
		}
	}
	s.Jobs[0].State = "INCOMPLETE"
	record.Bytes, _ = json.Marshal(s)
	if _, err := b.Job(t.Context(), record, "21"); !errors.Is(err, presentation.ErrNotAssessed) {
		t.Fatal("promoted incomplete reference", err)
	}
}

func TestBrowserRejectsHardlinksSymlinksAndBadMetadata(t *testing.T) {
	for _, kind := range []string{"hardlink", "symlink", "mode", "channel"} {
		t.Run(kind, func(t *testing.T) {
			b, path, _ := browserFixture(t)
			switch kind {
			case "hardlink":
				if err := os.Link(path, path+"-link"); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(path, path+"-target"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path+"-target", path); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := os.Chmod(path, 0640); err != nil {
					t.Fatal(err)
				}
			case "channel":
				p := filepath.Join(b.cfg.Root, "session/summary.json")
				if err := os.Chmod(p, 0644); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := b.Summary(t.Context(), "session", nil); !errors.Is(err, presentation.ErrInvalid) {
				t.Fatalf("accepted %s: %v", kind, err)
			}
		})
	}
}

func TestHistoryIsBoundedAndDoesNotReadAssessmentChannels(t *testing.T) {
	b, _, _ := browserFixture(t)
	if _, err := b.summary(t.Context(), "session", nil, &readBudget{left: 1}); !errors.Is(err, errReadBudget) {
		t.Fatal("read budget bypassed", err)
	}
	if err := os.Chmod(filepath.Join(b.cfg.Root, "session/assessments.json"), 0600); err != nil {
		t.Fatal(err)
	}
	h, err := b.List(t.Context(), 1)
	if err != nil || len(h.Sessions) != 1 || h.Partial {
		t.Fatal("summary list depended on job channel", err)
	}
	if err = os.Mkdir(filepath.Join(b.cfg.Root, "missing"), 0755); err != nil {
		t.Fatal(err)
	}
	h, err = b.List(t.Context(), 1)
	if err != nil || !h.Partial || h.Missing != 1 || len(h.Sessions) != 1 {
		t.Fatalf("incomplete discovery hidden: %+v %v", h, err)
	}
}

func TestHistoryDisclosesUnrecognizedEntries(t *testing.T) {
	b, _, _ := browserFixture(t)
	if err := os.Mkdir(filepath.Join(b.cfg.Root, "not-a-session!"), 0755); err != nil {
		t.Fatal(err)
	}
	h, err := b.List(t.Context(), 20)
	if err != nil || !h.Partial || h.Invalid != 1 || len(h.Sessions) != 1 {
		t.Fatalf("unrecognized entry hidden: %+v %v", h, err)
	}
}

func TestHistoryLimitRetainsNewestAndDisclosesDisplayTruncation(t *testing.T) {
	b, _, s := browserFixture(t)
	h := presentation.History{Sessions: []presentation.SessionBrief{{SessionID: "older", StartedAt: s.StartedAt.Add(-time.Hour)}}}
	if b.scanSummary(t.Context(), &h, s.SessionID, &readBudget{left: 64 << 20}, 1) || len(h.Sessions) != 1 || h.Sessions[0].SessionID != s.SessionID || !h.Truncated || h.Partial {
		t.Fatalf("listing limit conflated with failed discovery: %+v", h)
	}
}

func TestBrowserRejectsMisbindingEvenWithMatchingObjectDigest(t *testing.T) {
	mutations := map[string]func(*monitor.JobReport){
		"session":    func(r *monitor.JobReport) { r.Assessment.SessionID = "other-session" },
		"workflow":   func(r *monitor.JobReport) { r.Assessment.WorkflowID = "workflow-other" },
		"assessment": func(r *monitor.JobReport) { r.Assessment.AssessmentID = "assessment-other" },
		"job": func(r *monitor.JobReport) {
			r.Job.Build.Identity.JobID = "22"
			r.Assessment.Build = r.Job.Build
		},
		"config": func(r *monitor.JobReport) { r.ConfigDigest = acquire.Hash([]byte("other")) },
		"policy": func(r *monitor.JobReport) { r.Assessment.Policy.Digest = acquire.Hash([]byte("other")) },
		"status": func(r *monitor.JobReport) { r.Status, r.Assessment.Status = verify.Violation, verify.Violation },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			b, _, s := browserFixture(t)
			path := filepath.Join(b.cfg.Root, s.SessionID, "assessments/committed/object-assessment-job")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			r, err := monitor.DecodeReport(raw)
			if err != nil {
				t.Fatal("invalid fixture", err)
			}
			mutate(&r)
			data, _ := json.Marshal(r)
			if _, err := monitor.DecodeReport(data); err != nil {
				t.Fatal("fixture must pass standalone report validation", err)
			}
			if err := os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0440); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0440); err != nil {
				t.Fatal(err)
			}
			s.Jobs[0].Report.Digest = acquire.Hash(data)
			summary, _ := json.Marshal(s)
			if _, err := b.Job(t.Context(), presentation.SummaryRecord{Value: s, Bytes: summary}, "21"); !errors.Is(err, presentation.ErrInvalid) {
				t.Fatal("accepted correctly hashed but misbound report", err)
			}
		})
	}
}
