package input

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
	zipadapter "github.com/rabiv-org/rabiv/internal/adapters/archive"
	provadapter "github.com/rabiv-org/rabiv/internal/adapters/provenance"
	"github.com/rabiv-org/rabiv/internal/adapters/syft"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

type coreCI struct {
	build build.Context
	zip   []byte
}

func (c coreCI) Job(context.Context, build.Identity) (build.Context, []byte, error) {
	b, err := json.Marshal(c.build)
	return c.build, b, err
}
func (c coreCI) Artifacts(context.Context, build.Identity) ([]byte, error) { return c.zip, nil }

// A controlled scanner port emits supported test JSON. It is not actual Syft
// generation; the consumer below uses the real Syft binding validator.
type coreScanner struct{ mode string }

func (s coreScanner) Scan(_ context.Context, _ []byte, digest artifact.Digest) ([]byte, error) {
	if s.mode == "scan_error" {
		return nil, &acquire.InputError{Code: v1.ProducerError}
	}
	if s.mode == "wrong_sbom" {
		digest = acquire.Hash([]byte("different scanned file"))
	}
	return json.Marshal(map[string]any{"descriptor": map[string]string{"name": "syft", "version": "controlled-fixture"}, "schema": map[string]string{"version": "test"}, "source": map[string]any{"type": "file", "metadata": map[string]any{"digests": []artifact.Digest{digest}}}, "artifacts": []any{}})
}

func corePolicy(t *testing.T) policy.Pinned {
	t.Helper()
	p, err := policy.Decode([]byte(`{"schema_version":1,"id":"fixture","version":"1","rules":[
{"id":"process-allow","type":"process.allow","parameters":{"executables":["/usr/bin/go"]}},
{"id":"process-deny","type":"process.deny","parameters":{"executables":["/usr/bin/forbidden"]}},
{"id":"tcp-allow","type":"network.tcp.allow","parameters":{"destinations":[{"cidr":"10.0.0.0/24","ports":[443]}]}},
{"id":"tcp-deny","type":"network.tcp.deny","parameters":{"destinations":[{"cidr":"10.0.0.99/32"}]}},
{"id":"file-deny","type":"file.write_intent.deny","parameters":{"directories":["/protected"]}},
{"id":"digest","type":"artifact.require_digest_match","parameters":{}},
{"id":"provenance","type":"provenance.require","parameters":{}},
{"id":"complete","type":"provenance.require_complete","parameters":{}},
{"id":"sbom","type":"sbom.require_valid_binding","parameters":{}}
]}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func coreZIP(t *testing.T, mode string) []byte {
	t.Helper()
	if mode == "invalid_archive" {
		return []byte("not ZIP")
	}
	original := []byte("original artifact bytes")
	subject := original
	if mode == "tamper" || mode == "tamper_scan_error" {
		subject = []byte("changed after claim was recorded")
	}
	claim := acquire.Hash(original)
	if mode == "joint_change" {
		subject = []byte("jointly changed bytes and unauthenticated claim")
		claim = acquire.Hash(subject)
	}
	predicate := map[string]any{"buildDefinition": map[string]any{"buildType": "https://ci.example/build", "externalParameters": map[string]any{}}, "runDetails": map[string]any{"builder": map[string]string{"id": "https://ci.example/runner"}}}
	if mode == "incomplete_profile" {
		delete(predicate, "runDetails")
	}
	claims := []any{map[string]any{"name": "dist/app-v1.bin", "digest": map[string]string{"sha256": claim.Value}}}
	if mode == "multiple_subjects" || mode == "late_tamper_scan_error" {
		claims = append(claims, map[string]any{"name": "dist/app-v2.bin", "digest": map[string]string{"sha256": acquire.Hash([]byte("second artifact bytes")).Value}})
	}
	provenance, err := json.Marshal(map[string]any{"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1", "subject": claims, "predicate": predicate})
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string][]byte{"dist/app-v1.bin": subject}
	if mode == "multiple_subjects" || mode == "late_tamper_scan_error" {
		entries["dist/app-v2.bin"] = []byte("second artifact bytes")
	}
	if mode == "late_tamper_scan_error" {
		entries["dist/app-v2.bin"] = []byte("second artifact changed after claim")
	}
	if mode == "malformed_provenance" {
		provenance = []byte("not provenance JSON")
	}
	if mode == "invalid_digest_claim" {
		provenance = bytes.Replace(provenance, []byte(claim.Value), []byte(strings.Repeat("d", 40)), 1)
	}
	if mode != "missing_provenance" {
		entries["meta/provenance-v1.json"] = provenance
	}
	if mode == "ambiguous_provenance" {
		entries["meta/provenance-v2.json"] = []byte("another raw claim")
	}
	if mode == "bad_ambiguous_sbom_crc" {
		entries["sbom/a.json"] = []byte("first supplied SBOM")
		entries["sbom/b.json"] = []byte("second supplied SBOM")
	}
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	for name, data := range entries {
		f, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	result := out.Bytes()
	switch mode {
	case "bad_metadata_crc", "bad_ambiguous_sbom_crc":
		body := provenance
		if mode == "bad_ambiguous_sbom_crc" {
			body = entries["sbom/b.json"]
		}
		i := bytes.Index(result, body)
		if i < 0 {
			t.Fatal("CRC fault did not locate stored metadata bytes")
		}
		result[i+10] ^= 1
	}
	return result
}

type coreInput struct {
	runtime, static *Store
	request         verify.Request
	index           ingest.ArtifactIndex
}

func coreFixture(t *testing.T, mode string) coreInput {
	t.Helper()
	job := build.Context{Identity: build.Identity{Provider: build.GitLab, Instance: "https://ci.example", ProjectID: "5", JobID: "27"}, PipelineID: "73", Source: &build.SourceRevision{RepositoryURI: "https://ci.example/project", CommitSHA: strings.Repeat("a", 40), Ref: "main"}}
	return coreFixtureForJob(t, mode, job)
}

func coreFixtureForJob(t *testing.T, mode string, job build.Context) coreInput {
	t.Helper()
	ctx := t.Context()
	fetchCollector, fetchWorker, fetchFinalizer := fixture(t), fixture(t), fixture(t)
	work, final, captures, runtime := fixture(t), fixture(t), fixture(t), fixture(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	refs, err := ingest.FetchTo(ctx, coreCI{build: job, zip: coreZIP(t, mode)}, ingest.FetchChannels{Collector: fetchCollector, Worker: fetchWorker, Finalizer: fetchFinalizer}, "fetch", job.Identity, at, 1<<20, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	selection := ingest.Selection{Subjects: []string{"dist/app-*.bin"}, Provenance: "meta/provenance-*.json"}
	if mode == "bad_ambiguous_sbom_crc" {
		selection.SBOM = "sbom/*.json"
	}
	if mode == "missing_subject" {
		selection.Subjects = append(selection.Subjects, "required/*")
	}
	scannerMode := mode
	if mode == "tamper_scan_error" || mode == "runtime_and_scan_error" || mode == "late_tamper_scan_error" {
		scannerMode = "scan_error"
	}
	reader := zipadapter.Reader{Limits: zipadapter.Limits{Archive: 1 << 20, Entry: 1 << 18, Expanded: 1 << 19, Entries: 32, Ratio: 100}}
	wr, err := ingest.ProcessSelection(ctx, fetchWorker, work, reader, coreScanner{mode: scannerMode}, provadapter.Parser{}, refs.Worker, "worker", selection, 1<<20, 1<<18, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	finalized, err := ingest.FinalizeSelection(ctx, fetchFinalizer, work, final, ingest.FinalizeRequest{JobRef: refs.Finalizer, WorkerRef: &wr, ManifestID: "artifacts", WorkflowID: "workflow", GroupID: "subjects", Subjects: selection.Subjects, Selection: &selection, At: at, MaxArchive: 1 << 20, MaxEntry: 1 << 18, MaxSBOM: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	c := coreCapture(job, at, mode)
	cr, err := collect.StoreCapture(ctx, captures, c, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	var er artifact.ObjectReference
	if mode == "batch_background" || mode == "batch_runtime_violation" {
		rows, batchErr := collect.ProduceBatch(ctx, captures, runtime, collect.BatchRequest{Capture: cr, Targets: []collect.Target{{Build: job, WorkflowID: "workflow", ManifestID: "runtime"}}, ID: "shared-runtime", RunnerSystemID: "runner", HostID: c.HostID, BootID: c.BootID, At: at, MaxCapture: 64 << 10})
		if batchErr != nil || len(rows) != 1 || rows[0].Reference == nil {
			t.Fatalf("batch failed before stored assessment: %+v %v", rows, batchErr)
		}
		er = *rows[0].Reference
	} else {
		er, err = collect.Produce(ctx, captures, runtime, cr, []build.Context{job}, job.Identity, "workflow", "runtime", at, 64<<10)
	}
	if err != nil {
		t.Fatal(err)
	}
	b, err := final.Get(ctx, finalized.Index, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	index, err := ingest.DecodeArtifactIndex(b)
	if err != nil {
		t.Fatal(err)
	}
	window := evidence.ObservationWindow{From: at.Add(time.Second), Until: at.Add(30 * time.Second)}
	q := verify.Request{SessionID: "session", AssessmentID: "assessment", WorkflowID: "workflow", Build: job, HostID: c.HostID, BootID: c.BootID, JobWindow: &window, Sensors: []correlate.EventKind{correlate.ProcessExec, correlate.TCPConnect, correlate.FileWriteIntent}, EvidenceRef: &er, ArtifactRef: &finalized.Manifest, IndexRef: &finalized.Index, JobRef: &refs.Finalizer, GroupID: "subjects", Selection: &selection, StaticApplicable: true, RecordedAt: at}
	return coreInput{runtime: runtime, static: final, request: q, index: index}
}

func coreCapture(job build.Context, at time.Time, mode string) correlate.Capture {
	start, end := at.Add(time.Second), at.Add(35*time.Second)
	id := strings.Repeat("b", 64)
	c := correlate.Capture{Version: "runtime-capture/v1", CaptureID: "capture", HostID: "fixture-host", BootID: "fixture-boot", Window: evidence.ObservationWindow{From: at, Until: at.Add(time.Minute)}, Containers: []correlate.Container{{ID: id, At: start, StartedAt: &start, FinishedAt: &end, JobID: job.Identity.JobID, ProjectID: job.Identity.ProjectID, PipelineID: job.PipelineID, CommitSHA: job.Source.CommitSHA, RawRole: "build"}}, Gaps: []evidence.Gap{}, Diagnostics: []correlate.Diagnostic{}, Events: []correlate.Event{
		{Kind: correlate.ProcessExec, At: at.Add(5 * time.Second), Source: "TETRAGON", ContainerID: id[:19], ExecID: "exec", Binary: "/usr/bin/go"},
		{Kind: correlate.TCPConnect, At: at.Add(6 * time.Second), Source: "TETRAGON", ContainerID: id[:19], ExecID: "exec", DestinationAddress: "10.0.0.1", DestinationPort: 443},
		{Kind: correlate.FileWriteIntent, At: at.Add(7 * time.Second), Source: "TETRAGON", ContainerID: id[:19], ExecID: "exec", FilePath: "/build/output", WriteMask: 2},
	}}
	if mode == "runtime_violation" || mode == "runtime_and_scan_error" || mode == "batch_runtime_violation" {
		c.Events[0].Binary = "/usr/bin/forbidden"
	}
	if mode == "batch_background" || mode == "batch_runtime_violation" {
		c.Containers[0].RunnerSystemID = "runner"
		c.Events = append(c.Events,
			correlate.Event{Kind: correlate.ProcessExec, At: at.Add(5 * time.Second), Source: "TETRAGON", ExecID: "unattributed", Binary: "/usr/bin/go"},
			correlate.Event{Kind: correlate.ProcessExit, At: at.Add(8 * time.Second), Source: "TETRAGON", ContainerID: id[:17], ExecID: "unseen-fork", ParentExecID: "exec"},
		)
	}
	if mode == "tcp_violation" {
		c.Events[1].DestinationAddress, c.Events[1].DestinationPort = "10.0.0.99", 8080
	}
	if mode == "file_violation" {
		c.Events[2].FilePath = "/protected/key"
	}
	if mode == "interrupted" {
		c.Interrupted = true
	}
	if mode == "loss" {
		c.Dropped = 3
		count := uint64(7)
		c.Events = append(c.Events, correlate.Event{Kind: correlate.SourceLoss, At: at.Add(8 * time.Second), Source: "TETRAGON", LossCount: &count})
	}
	if mode == "unobserved_scope" || mode == "unobserved_unknown_role" {
		second := c.Containers[0]
		second.ID = strings.Repeat("d", 64)
		if mode == "unobserved_unknown_role" {
			second.RawRole = "new-role"
		}
		c.Containers = append(c.Containers, second)
	}
	return c
}

func assessCore(t *testing.T, c coreInput) verify.Assessment {
	t.Helper()
	a, err := verify.Assess(t.Context(), verify.Sources{Runtime: c.runtime, Static: c.static}, verify.Checks{Provenance: provadapter.Parser{}.Inspect, SBOM: syft.Validate}, c.request, corePolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// Same-UID controlled filesystem integration: real durable Put/Get and all
// producer/parser/verifier paths, not live GitLab, real telemetry or OS isolation.
func TestThinCoreStoredEvidenceOutcomes(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want verify.Status
	}{
		{"normal", verify.NoViolationObserved}, {"runtime_violation", verify.Violation},
		{"batch_background", verify.NoViolationObserved}, {"batch_runtime_violation", verify.Violation},
		{"multiple_subjects", verify.NoViolationObserved},
		{"tcp_violation", verify.Violation}, {"file_violation", verify.Violation},
		{"tamper", verify.Violation}, {"joint_change", verify.NoViolationObserved},
		{"missing_provenance", verify.Violation}, {"incomplete_profile", verify.Violation},
		{"malformed_provenance", verify.Violation}, {"invalid_digest_claim", verify.Violation},
		{"wrong_sbom", verify.Violation}, {"scan_error", verify.AssessmentError},
		{"invalid_archive", verify.AssessmentError}, {"ambiguous_provenance", verify.Inconclusive},
		{"missing_subject", verify.Violation}, {"interrupted", verify.Inconclusive}, {"loss", verify.Inconclusive},
		{"tamper_scan_error", verify.Violation},
		{"late_tamper_scan_error", verify.Violation},
		{"runtime_and_scan_error", verify.Violation},
		{"unobserved_scope", verify.Inconclusive}, {"unobserved_unknown_role", verify.Inconclusive},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			input := coreFixture(t, tc.mode)
			a := assessCore(t, input)
			if a.Status != tc.want {
				t.Fatalf("got %s want %s; problems=%+v", a.Status, tc.want, a.Problems)
			}
			if len(a.Rules) != 9 || a.Runtime.Coverage != evidence.CoverageUnknown {
				t.Fatal("rule omitted or unknown observation coverage promoted")
			}
			if tc.mode == "multiple_subjects" {
				if len(a.ResolvedSubjects) != 2 {
					t.Fatal("selection lost a glob match")
				}
				for _, r := range a.Rules {
					if (r.Type == policy.ArtifactDigest || r.Type == policy.SBOMBinding) && r.Evaluated != 2 {
						t.Fatal("not every selected subject checked", r)
					}
				}
			}
			if tc.mode == "normal" || tc.mode == "tamper" {
				t.Logf("controlled stored input: status=%s policy=%s evidence=%s artifact=%s index=%s", a.Status, a.Policy.Digest.Value, a.EvidenceRef.Digest.Value, a.ArtifactRef.Digest.Value, a.IndexRef.Digest.Value)
			}
			if tc.mode == "normal" || tc.mode == "joint_change" {
				if a.ProfileComplete == nil || !*a.ProfileComplete || a.Origin != "UNAUTHENTICATED" {
					t.Fatal("profile completeness invented authentication or was lost")
				}
			}
			if (tc.mode == "malformed_provenance" || tc.mode == "invalid_digest_claim") && len(a.ProvenanceIssues) == 0 {
				t.Fatal("raw provenance parser issues hidden")
			}
			if (tc.mode == "tamper_scan_error" || tc.mode == "runtime_and_scan_error" || tc.mode == "late_tamper_scan_error") && !slices.ContainsFunc(a.Problems, func(p verify.Problem) bool { return p.Status == verify.AssessmentError }) {
				t.Fatal("valid digest violation erased independent scan error")
			}
			if tc.mode == "late_tamper_scan_error" && !slices.ContainsFunc(a.Rules, func(r verify.RuleResult) bool {
				return r.Type == policy.ArtifactDigest && r.Status == verify.Violation && r.Evaluated == 2 && len(r.Findings) == 1 && r.Findings[0].Subject == "dist/app-v2.bin"
			}) {
				t.Fatal("later validated artifact did not independently support the digest finding")
			}
			if tc.mode == "loss" && (a.Runtime.LocalDropped == nil || *a.Runtime.LocalDropped != 3 || len(a.Runtime.SourceLoss) != 1 || a.Runtime.SourceLoss[0].Count != 7) {
				t.Fatal("local and source loss reports were combined or hidden")
			}
		})
	}
}

func corruptCoreObject(t *testing.T, s *Store, ref artifact.ObjectReference) {
	t.Helper()
	name := "object-" + ref.ID
	f, err := s.committed.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Chmod(0600); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	f, err = s.committed.OpenFile(name, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(f, "corrupted protected bytes"); err != nil {
		t.Fatal(err)
	}
	if err := f.Chmod(0440); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(t.Context(), ref, 1<<20); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("fault did not reach the digest check: %v", err)
	}
}

func TestThinCoreIntegrityErrorsDoNotBecomePolicyViolations(t *testing.T) {
	input := coreFixture(t, "normal")
	corruptCoreObject(t, input.static, input.index.Subjects[0].Reference)
	a := assessCore(t, input)
	if a.Status != verify.AssessmentError || slices.ContainsFunc(a.Rules, func(r verify.RuleResult) bool { return r.Status == verify.Violation }) {
		t.Fatal("corrupt protected object used to confirm a policy violation")
	}
	input = coreFixture(t, "runtime_violation")
	corruptCoreObject(t, input.static, input.index.Subjects[0].Reference)
	a = assessCore(t, input)
	if a.Status != verify.Violation || !slices.ContainsFunc(a.Problems, func(p verify.Problem) bool { return p.Code == "SUBJECT_READ_FAILED" }) {
		t.Fatal("unrelated integrity error erased an admissible runtime finding")
	}
}

func TestThinCoreExpectedContextCannotBeSubstituted(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*verify.Request)
	}{
		{"workflow", func(q *verify.Request) { q.WorkflowID = "other" }},
		{"project", func(q *verify.Request) { q.Build.Identity.ProjectID = "6" }},
		{"job", func(q *verify.Request) { q.Build.Identity.JobID = "28" }},
		{"pipeline", func(q *verify.Request) { q.Build.PipelineID = "74" }},
		{"commit", func(q *verify.Request) { q.Build.Source.CommitSHA = strings.Repeat("c", 40) }},
		{"source_ref", func(q *verify.Request) { q.Build.Source.Ref = "other" }},
		{"host", func(q *verify.Request) { q.HostID = "other-host" }},
		{"boot", func(q *verify.Request) { q.BootID = "other-boot" }},
		{"group", func(q *verify.Request) { q.GroupID = "other-group" }},
		{"job_ref", func(q *verify.Request) { q.JobRef.ID = "other-job-snapshot" }},
		{"selection", func(q *verify.Request) { q.Selection.Provenance = "other/*.json" }},
		{"index_ref", func(q *verify.Request) { q.IndexRef.ID = "absent-index" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := coreFixture(t, "normal")
			tc.alter(&input.request)
			a := assessCore(t, input)
			if a.Status != verify.AssessmentError || slices.ContainsFunc(a.Rules, func(r verify.RuleResult) bool { return r.Status == verify.Violation }) {
				t.Fatalf("substitution accepted or turned into a violation: %+v", a.Problems)
			}
		})
	}
}

func TestThinCoreMandatoryChecksCannotBeDisabledByPolicy(t *testing.T) {
	input := coreFixture(t, "normal")
	corruptCoreObject(t, input.static, input.index.Subjects[0].Reference)
	p, err := policy.Decode([]byte(`{"schema_version":1,"id":"runtime-only","version":"1","rules":[{"id":"process","type":"process.allow","parameters":{"executables":["/usr/bin/go"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := verify.Assess(t.Context(), verify.Sources{Runtime: input.runtime, Static: input.static}, verify.Checks{Provenance: provadapter.Parser{}.Inspect, SBOM: syft.Validate}, input.request, p)
	if err != nil || a.Status != verify.AssessmentError || !slices.ContainsFunc(a.Problems, func(p verify.Problem) bool { return p.Code == "SUBJECT_READ_FAILED" }) {
		t.Fatal("policy disabled mandatory byte integrity checks")
	}
}

func TestThinCoreArchiveFailureRetainsValidatedPartialSubjects(t *testing.T) {
	input := coreFixture(t, "bad_metadata_crc")
	if input.index.Failure == nil || input.index.Failure.Code != v1.InvalidInput || !input.index.Selection.InventoryComplete || len(input.index.Subjects) != 1 || len(input.index.Selection.Missing) != 0 {
		t.Fatalf("CRC failure lost admitted subject bytes or fabricated absence: %+v", input.index)
	}
	if _, err := input.static.Get(t.Context(), input.index.Subjects[0].Reference, 1<<18); err != nil {
		t.Fatal("admitted subject not readable after finalization", err)
	}
	a := assessCore(t, input)
	if a.Status != verify.AssessmentError {
		t.Fatalf("failed member read became clean or known absence: %s", a.Status)
	}
	b, err := input.static.Get(t.Context(), *input.index.Metadata, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := ingest.DecodeSBOMBundle(b)
	if err != nil || slices.Contains(metadata.Issues, "PROVENANCE_MISSING") {
		t.Fatal("known member read failure was mislabeled as absent provenance", err)
	}
}

func TestThinCoreInternalIndexStrictDecoding(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func([]byte) []byte
	}{
		{"unknown_field", func(b []byte) []byte { return append([]byte(`{"unexpected":true,`), b[1:]...) }},
		{"duplicate", func(b []byte) []byte { return append([]byte(`{"version":"artifact-index/v1",`), b[1:]...) }},
		{"unsupported_version", func(b []byte) []byte {
			return bytes.Replace(b, []byte("artifact-index/v1"), []byte("artifact-index/v99"), 1)
		}},
		{"trailing_value", func(b []byte) []byte { return append(b, []byte(" {}")...) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := coreFixture(t, "normal")
			b, err := input.static.Get(t.Context(), *input.request.IndexRef, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			bad := tc.alter(b)
			ref, err := input.static.Put(t.Context(), "invalid-index", bytes.NewReader(bad), 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			input.request.IndexRef = &ref
			a := assessCore(t, input)
			if a.Status != verify.AssessmentError || !slices.ContainsFunc(a.Problems, func(p verify.Problem) bool { return p.Code == "ARTIFACT_INDEX_INVALID_BINDING" }) {
				t.Fatalf("invalid internal JSON accepted or failed for unrelated reason: %+v", a.Problems)
			}
		})
	}
}

func TestThinCoreAmbiguousSBOMPartialCRC(t *testing.T) {
	c := coreFixture(t, "bad_ambiguous_sbom_crc")
	m, err := v1.DecodeArtifactManifest(coreBytes(t, c.static, *c.request.ArtifactRef))
	if err != nil || m.State != v1.Failed || m.Payload != nil || m.Failure == nil || m.Failure.Code != v1.InvalidInput {
		t.Fatalf("expected a bound FAILED producer manifest, got %+v, %v", m, err)
	}
	i := c.index
	if !i.Manifest.Equal(*c.request.ArtifactRef) || i.Failure == nil || *i.Failure != *m.Failure ||
		!i.Selection.InventoryComplete || !i.Selection.Request.Equal(*c.request.Selection) ||
		!slices.Equal(i.Selection.SBOMMatches, []string{"sbom/a.json", "sbom/b.json"}) ||
		len(i.Subjects) != 1 || i.Subjects[0].Subject.Name != "dist/app-v1.bin" || i.Metadata == nil {
		t.Fatalf("index lost the request, failure, ambiguity or partial subject: %+v", i)
	}
	if got := string(coreBytes(t, c.static, i.Subjects[0].Reference)); got != "original artifact bytes" {
		t.Fatalf("retained subject bytes = %q", got)
	}
	b, err := ingest.DecodeSBOMBundle(coreBytes(t, c.static, *i.Metadata))
	if err != nil || b.ExistingSBOM != nil || len(b.SBOMs) != 0 || len(b.SBOMCandidates) != 1 || b.SBOMCandidates[0].Name != "sbom/a.json" {
		t.Fatalf("partial candidates lost, promoted or scanned: %+v, %v", b, err)
	}
	if got := string(coreBytes(t, c.static, b.SBOMCandidates[0].Reference)); got != "first supplied SBOM" {
		t.Fatalf("retained candidate bytes = %q", got)
	}
	a := assessCore(t, c)
	if a.Status != verify.AssessmentError || !slices.ContainsFunc(a.Problems, func(p verify.Problem) bool { return p.Code == "STATIC_PRODUCER_FAILED" }) {
		t.Fatalf("expected CRC producer error, got %s, %+v", a.Status, a.Problems)
	}
}

func coreBytes(t *testing.T, s *Store, ref artifact.ObjectReference) []byte {
	t.Helper()
	b, err := s.Get(t.Context(), ref, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func changeCoreEvidence(t *testing.T, c *coreInput, change func(*v1.EvidenceManifest)) v1.EvidenceManifest {
	t.Helper()
	m, err := v1.DecodeEvidenceManifest(coreBytes(t, c.runtime, *c.request.EvidenceRef))
	if err != nil {
		t.Fatal(err)
	}
	change(&m)
	m.ManifestID = "modified-runtime"
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := c.runtime.Put(t.Context(), m.ManifestID, bytes.NewReader(b), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	c.request.EvidenceRef = &ref
	return m
}

func TestThinCoreConflictingManifestContexts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mode   string
		change func(runtime, expected *build.Context)
	}{
		{"pipeline", "runtime_violation", func(r, q *build.Context) { r.PipelineID, q.PipelineID = "74", "" }},
		{"source_commit", "tamper", func(r, q *build.Context) { r.Source.CommitSHA, q.Source = strings.Repeat("b", 40), nil }},
		{"source_ref", "tamper", func(r, q *build.Context) { r.Source.Ref, q.Source.Ref = "different", "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := coreFixture(t, tc.mode)
			m := changeCoreEvidence(t, &c, func(m *v1.EvidenceManifest) { tc.change(&m.Build, &c.request.Build) })
			static, err := v1.DecodeArtifactManifest(coreBytes(t, c.static, *c.request.ArtifactRef))
			if err != nil || m.Validate() != nil || !m.Build.Consistent(c.request.Build) || !static.Build.Consistent(c.request.Build) || m.Build.Consistent(static.Build) {
				t.Fatal("expected individually valid manifests with a pairwise contradiction", err)
			}
			a := assessCore(t, c)
			if a.Status != verify.AssessmentError || a.RuntimeStatus != verify.AssessmentError || a.StaticStatus != verify.AssessmentError ||
				slices.ContainsFunc(a.Rules, func(r verify.RuleResult) bool { return len(r.Findings) != 0 || r.Evaluated != 0 }) {
				t.Fatalf("contradictory inputs supported a finding or evaluation: status=%s problems=%+v", a.Status, a.Problems)
			}
			for _, ref := range []*artifact.ObjectReference{c.request.EvidenceRef, c.request.ArtifactRef} {
				if !slices.ContainsFunc(a.Problems, func(p verify.Problem) bool {
					return p.Code == "MANIFEST_BUILD_CONTEXT_CONFLICT" && p.Reference != nil && p.Reference.Equal(*ref)
				}) {
					t.Fatalf("missing conflict reference for %s: %+v", ref.ID, a.Problems)
				}
			}
		})
	}
}

func TestThinCoreMissingContextDoesNotContradictKnownManifestContext(t *testing.T) {
	c := coreFixture(t, "tamper")
	c.request.Build.Source = nil
	changeCoreEvidence(t, &c, func(m *v1.EvidenceManifest) { m.Build.Source = nil })
	a := assessCore(t, c)
	if a.Status != verify.Violation || a.RuntimeStatus != verify.Inconclusive || a.StaticStatus != verify.Violation {
		t.Fatalf("missing context erased an independently admissible finding: %+v", a.Problems)
	}
}

func TestThinCoreRuntimeEventTimeAdmissibility(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*coreInput, *v1.EvidenceManifest)
		want   verify.Status
		reason string
	}{
		{"outside_observation", func(c *coreInput, m *v1.EvidenceManifest) {
			m.Payload.ObservationWindow.From = c.request.RecordedAt.Add(6 * time.Second)
		}, verify.Inconclusive, "EVENT_OUTSIDE_OBSERVATION_WINDOW"},
		{"before_job", func(c *coreInput, _ *v1.EvidenceManifest) {
			c.request.JobWindow.From = c.request.RecordedAt.Add(6 * time.Second)
		}, verify.Inconclusive, "EVENT_OUTSIDE_JOB_WINDOW"},
		{"after_job", func(c *coreInput, _ *v1.EvidenceManifest) {
			c.request.JobWindow.Until = c.request.RecordedAt.Add(4 * time.Second)
		}, verify.Inconclusive, "EVENT_OUTSIDE_JOB_WINDOW"},
		{"closed_boundaries", func(c *coreInput, m *v1.EvidenceManifest) {
			at := c.request.RecordedAt.Add(5 * time.Second)
			m.Payload.ObservationWindow.From, c.request.JobWindow.From, c.request.JobWindow.Until = at, at, at
		}, verify.Violation, ""},
		{"unknown_job_window", func(c *coreInput, _ *v1.EvidenceManifest) {
			c.request.JobWindow = nil
		}, verify.Violation, "JOB_OR_OBSERVATION_WINDOW_UNKNOWN"},
		{"unknown_observation_window", func(_ *coreInput, m *v1.EvidenceManifest) {
			m.Payload.ObservationWindow = nil
		}, verify.Violation, "JOB_OR_OBSERVATION_WINDOW_UNKNOWN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := coreFixture(t, "runtime_violation")
			changeCoreEvidence(t, &c, func(m *v1.EvidenceManifest) { tc.change(&c, m) })
			a := assessCore(t, c)
			if a.Status != tc.want || (tc.reason != "" && !slices.ContainsFunc(a.Problems, func(p verify.Problem) bool {
				return p.Code == tc.reason && p.Status == verify.Inconclusive
			})) {
				t.Fatalf("got %s, want %s; problems=%+v", a.Status, tc.want, a.Problems)
			}
			for _, r := range a.Rules {
				if (r.Type == policy.ProcessAllow || r.Type == policy.ProcessDeny) &&
					((len(r.Findings) == 1) != (tc.want == verify.Violation) || (r.Evaluated == 1) != (tc.want == verify.Violation)) {
					t.Fatalf("unexpected process evaluation: %+v", r)
				}
			}
		})
	}
}
