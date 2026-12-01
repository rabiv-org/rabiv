package correlate

import (
	"bytes"
	"encoding/json"
	"math/bits"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
)

func TestMetadataUncertaintyKeepsJobRoleAndUnknownRelevance(t *testing.T) {
	c := fixtureCapture()
	c.Containers = []Container{observation(strings.Repeat("b", 64), "12", c.Window.From, c.Window.Until), observation(strings.Repeat("c", 64), "13", c.Window.From, c.Window.Until)}
	jobs := []build.Context{target("12"), target("13")}
	for _, tc := range []struct {
		name          string
		change        func(*Capture)
		first, second int
	}{
		{"other_job_missing_start", func(c *Capture) { c.Containers[1].StartedAt = nil }, 0, 1},
		{"other_job_missing_commit", func(c *Capture) { c.Containers[1].CommitSHA = "" }, 0, 1},
		{"helper_only", func(c *Capture) { c.Containers[0].StartedAt = nil; c.Containers[0].RawRole = "predefined" }, 0, 0},
		{"unknown_role", func(c *Capture) { c.Containers[0].StartedAt = nil; c.Containers[0].RawRole = "" }, 1, 0},
		{"unknown_job", func(c *Capture) { c.Containers[1].StartedAt = nil; c.Containers[1].JobID = "" }, 1, 1},
		{"capture_wide", func(c *Capture) { c.Gaps = []evidence.Gap{{Code: evidence.TruncatedRecord}} }, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := c
			v.Containers = slices.Clone(c.Containers)
			tc.change(&v)
			r, err := Resolve(v, jobs)
			if err != nil {
				t.Fatal(err)
			}
			u := DescribeUncertainty(v, jobs, "")
			if err := u.Validate(r); err != nil {
				t.Fatal(err)
			}
			roles := []build.ContainerRole{build.RoleBuild}
			if len(u.GapsFor(jobs[0].Identity, roles)) != tc.first || len(u.GapsFor(jobs[1].Identity, roles)) != tc.second {
				t.Fatalf("job gap relevance %+v", u)
			}
		})
	}
}

func TestMissingRuntimeStateIsNotInventedFromLifecycle(t *testing.T) {
	c := fixtureCapture()
	o := observation(strings.Repeat("b", 64), "12", c.Window.From, c.Window.Until)
	start := o
	start.StartedAt, start.FinishedAt, start.Action = nil, nil, "start"
	start.At = c.Window.From.Add(time.Second)
	for _, tc := range []struct {
		name         string
		observations []Container
		want         bool
	}{
		{"start_without_inspect", []Container{start}, true},
		{"first_start_witnessed", []Container{o, start}, false},
		{"restart_without_new_state", []Container{o, start, func() Container { x := start; x.At = x.At.Add(time.Second); return x }()}, true},
		{"unknown_inspect_not_prestart", []Container{o, func() Container { x := start; x.Action = ""; return x }()}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := c
			v.Containers = tc.observations
			r, err := Resolve(v, []build.Context{target("12")})
			if err != nil {
				t.Fatal(err)
			}
			u := DescribeUncertainty(v, []build.Context{target("12")}, "")
			if u.Validate(r) != nil {
				t.Fatal("invalid context")
			}
			if got := len(u.GapsFor(target("12").Identity, []build.ContainerRole{build.RoleBuild})) > 0; got != tc.want {
				t.Fatalf("missing start was hidden/invented: %+v", u)
			}
			for _, row := range r.Scopes {
				if !row.Execution.StartedAt.Equal(c.Window.From) {
					t.Fatal("lifecycle time became actual start")
				}
			}
		})
	}
}

func TestUncertaintyEncodingDeterministicAndBounded(t *testing.T) {
	c := fixtureCapture()
	for i, job := range []string{"12", "13", "14"} {
		o := observation(strings.Repeat(string(rune('b'+i)), 64), job, c.Window.From, c.Window.Until)
		o.PipelineID, o.CommitSHA = "", ""
		c.Containers = append(c.Containers, o)
	}
	jobs := []build.Context{target("12"), target("13"), target("14")}
	want := jsonBytes(t, DescribeUncertainty(c, jobs, "missing"))
	for range 25 {
		if got := jsonBytes(t, DescribeUncertainty(c, jobs, "missing")); !bytes.Equal(want, got) {
			t.Fatal("same capture produced conflicting immutable bytes")
		}
	}
	// All roles and metadata codes are closed enums. Measure their worst-case
	// per-job wrapper independently of the already budgeted identity bytes.
	j := JobUncertainty{Build: target("12").Identity, Metadata: []RoleGap{}}
	for _, role := range []build.ContainerRole{build.RoleBuild, build.RolePredefined, build.RoleCacheInit, build.RoleService, build.RoleUnknown} {
		for _, code := range []evidence.GapCode{evidence.UnresolvedScope, evidence.AmbiguousScope, evidence.ScopeMetadataUnavailable} {
			j.Metadata = append(j.Metadata, RoleGap{Role: role, Code: code})
		}
	}
	if overhead := len(jsonBytes(t, j)) - len(jsonBytes(t, j.Build)) + 1; overhead > 2048 {
		t.Fatalf("job overhead %d", overhead)
	}
	at := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	u := UncertaintyContext{Window: evidence.ObservationWindow{From: at, Until: at}, CaptureGaps: []evidence.Gap{}, Jobs: []JobUncertainty{}}
	u.HostPIDNamespace = HostPIDNamespace{Inum: ^uint32(0), HostID: strings.Repeat("h", 128), BootID: strings.Repeat("b", 128), CaptureID: strings.Repeat("c", 128)}
	for _, code := range []evidence.GapCode{evidence.TruncatedRecord, evidence.UnresolvedScope, evidence.AmbiguousScope, evidence.ScopeMetadataUnavailable, evidence.ObservationInterrupted} {
		u.CaptureGaps = append(u.CaptureGaps, evidence.Gap{Code: code})
	}
	if len(jsonBytes(t, u)) > 1024 {
		t.Fatal("context header reservation exceeded")
	}
	for range 1024 {
		u.Jobs = append(u.Jobs, j)
	}
	actual, err := encodedSize(u, MaxUncertaintyBytes)
	if err != nil || actual != int64(len(jsonBytes(t, u))) {
		t.Fatalf("encoding mismatch %d %v", actual, err)
	}
	legacy := uint64(MaxCaptureBytes + 1131*MaxCaptureRecords + 19*MaxDiagnosticRecords + ScopeBudgetBytes + 4096)
	upper, carry := bits.Add64(legacy, uint64(MaxUncertaintyBytes)+16, 0) // key, colon, comma
	if carry != 0 || upper > uint64(MaxEvidenceBytes) {
		t.Fatalf("v2 broke M05: %d", upper)
	}
	var measured UncertaintyContext
	if json.Unmarshal(jsonBytes(t, u), &measured) != nil {
		t.Fatal("not JSON")
	}
	t.Logf("legacy bound=%d v2 bound=%d ceiling=%d", legacy, upper, MaxEvidenceBytes)
}

func TestUncertaintyCannotHideCaptureFaultOrInventMetadata(t *testing.T) {
	c := fixtureCapture()
	c.Gaps = []evidence.Gap{{Code: evidence.TruncatedRecord}}
	r, err := Resolve(c, []build.Context{target("12")})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*UncertaintyContext)
	}{
		{"hidden_truncation", func(u *UncertaintyContext) { u.CaptureGaps = []evidence.Gap{} }},
		{"duplicate_capture_gap", func(u *UncertaintyContext) { u.CaptureGaps = append(u.CaptureGaps, u.CaptureGaps[0]) }},
		{"unknown_gap", func(u *UncertaintyContext) { u.CaptureGaps[0].Code = "UNKNOWN" }},
		{"duplicate_role_gap", func(u *UncertaintyContext) {
			g := RoleGap{Role: build.RoleBuild, Code: evidence.UnresolvedScope}
			u.Jobs[0].Metadata = []RoleGap{g, g}
		}},
		{"oversized_identity", func(u *UncertaintyContext) { u.Jobs[0].Build.JobID = strings.Repeat("1", int(MaxIdentityBytes)) }},
		{"unknown_target_list", func(u *UncertaintyContext) { u.Jobs = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := DescribeUncertainty(c, []build.Context{target("12")}, "")
			tc.change(&u)
			if u.Validate(r) == nil {
				t.Fatal("invalid uncertainty context accepted")
			}
		})
	}
}
