package correlate

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
)

func TestRunnerConsistencyDoesNotRemoveCompetingEpochsOrIDs(t *testing.T) {
	for _, tc := range []struct {
		name, runner, want string
		competing          bool
	}{
		{"matched", "s_expected", "MATCHED", false},
		{"missing", "", "UNRESOLVED", false},
		{"different", "s_other", "UNRESOLVED", false},
		{"competing_foreign_id", "s_expected", "AMBIGUOUS", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fixtureCapture()
			o := observation(strings.Repeat("a", 64), "12", c.Window.From, c.Window.Until)
			o.RunnerSystemID = tc.runner
			c.Containers = []Container{o}
			if tc.competing {
				other := o
				other.ID = strings.Repeat("a", 63) + "b"
				other.RunnerSystemID = "s_other"
				other.JobID = "other"
				c.Containers = append(c.Containers, other)
			}
			c.Events = []Event{{Kind: ProcessExec, At: c.Window.From, Source: "TETRAGON", ContainerID: o.ID[:12], ExecID: "process", Binary: "/bin/sh"}}
			raw, _ := json.Marshal(c)
			_, r, err := DecodeAndResolveOnRunner(raw, 1<<20, []build.Context{target("12")}, "s_expected")
			if err != nil || r.Events[0].Resolution != tc.want {
				t.Fatalf("runner attribution: %+v %v", r, err)
			}
			if tc.want == "UNRESOLVED" && !slices.Contains(r.Gaps, evidence.Gap{Code: evidence.UnresolvedScope}) {
				t.Fatal("missing runner uncertainty")
			}
			if tc.runner == "" {
				legacy, err := Resolve(c, []build.Context{target("12")})
				if err != nil || legacy.Events[0].Resolution != "MATCHED" {
					t.Fatal("changed legacy opt-in behavior")
				}
			}
		})
	}
}
