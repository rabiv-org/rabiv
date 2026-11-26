package correlate

import (
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/domain/build"
)

func derivedFixture(t *testing.T) Result {
	t.Helper()
	c := fixtureCapture()
	id := strings.Repeat("b", 64)
	c.Containers = []Container{observation(id, "12", c.Window.From, c.Window.Until)}
	c.Events = []Event{
		{Kind: ProcessExec, At: c.Window.From.Add(time.Second), Source: "TETRAGON", ContainerID: id[:7], ExecID: "parent"},
		{Kind: ProcessExec, At: c.Window.From.Add(2 * time.Second), Source: "TETRAGON", ContainerID: id[:29], ExecID: "child", ParentExecID: "parent"},
		{Kind: TCPConnect, At: c.Window.From.Add(3 * time.Second), Source: "TETRAGON", ContainerID: id[:41], ExecID: "child"},
	}
	r, err := Resolve(c, []build.Context{target("12")})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDerivedClaimsVerifyWithoutReattribution(t *testing.T) {
	r := derivedFixture(t)
	if CheckScopeClaims(r.Scopes, r.Events) != nil || CheckProcessLinks(r.Events) != nil {
		t.Fatal("rejected actual producer linkage")
	}
	for _, tc := range []struct {
		name  string
		alter func(*Result)
	}{
		{"scope_id", func(r *Result) { r.Scopes[0].Execution.ScopeID = "invented" }},
		{"host", func(r *Result) { r.Scopes[0].Execution.HostID = "other" }},
		{"role", func(r *Result) { r.Scopes[0].Execution.Role = build.RoleService }},
		{"wrong_job", func(r *Result) { r.Events[0].JobID = "other" }},
		{"wrong_prefix", func(r *Result) { r.Events[0].Event.ContainerID = "cccc" }},
		{"outside_epoch", func(r *Result) { r.Events[0].Event.At = r.Scopes[0].Execution.StartedAt.Add(-time.Second) }},
		{"ambiguous_epoch", func(r *Result) {
			s := r.Scopes[0]
			s.Execution.StartedAt = s.Execution.StartedAt.Add(time.Nanosecond)
			s.Execution.ScopeID = scopeID(Capture{HostID: s.Execution.HostID, BootID: s.Execution.BootID}, Container{ID: s.Execution.Container.CanonicalID, StartedAt: &s.Execution.StartedAt})
			r.Scopes = append(r.Scopes, s)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := derivedFixture(t)
			tc.alter(&r)
			if CheckScopeClaims(r.Scopes, r.Events) == nil {
				t.Fatal("contradictory derived scope accepted")
			}
		})
	}
	for _, field := range []string{"process", "parent"} {
		t.Run(field, func(t *testing.T) {
			r := derivedFixture(t)
			if field == "process" {
				r.Events[2].ProcessObserved = false
			} else {
				r.Events[1].ParentObserved = false
			}
			if CheckProcessLinks(r.Events) == nil {
				t.Fatal("forged linkage flag accepted")
			}
		})
	}
}

func TestDerivedClaimsPermitUnknownProcessAndOtherJobs(t *testing.T) {
	c := fixtureCapture()
	for i, job := range []string{"12", "13"} {
		id := strings.Repeat(string(rune('b'+i)), 64)
		c.Containers = append(c.Containers, observation(id, job, c.Window.From, c.Window.Until))
		c.Events = append(c.Events, Event{Kind: ProcessExit, Source: "TETRAGON", At: c.Window.From, ContainerID: id[:13]})
	}
	r, err := Resolve(c, []build.Context{target("12"), target("13")})
	if err != nil || CheckScopeClaims(r.Scopes, r.Events) != nil || CheckProcessLinks(r.Events) != nil {
		t.Fatal("legitimate unknown ancestry or multi-job record rejected")
	}
	if len(r.Scopes) != 2 || r.Events[0].JobID == r.Events[1].JobID || r.Events[0].ProcessObserved {
		t.Fatal("test did not exercise distinct jobs and missing process metadata")
	}
}
