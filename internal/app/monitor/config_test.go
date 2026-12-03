package monitor

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/rabiv-org/rabiv/internal/domain/build"
)

func testConfig() Config {
	return Config{SchemaVersion: 1, GitLab: GitLabConfig{Instance: "https://gitlab.example", ProjectID: "9", RunnerID: "12", RunnerSystemID: "s_test", ArtifactOrigins: []string{}}, HostID: "host",
		Capture: CaptureConfig{DurationSeconds: 720, MaxBytes: 64 << 20, MaxRecords: 100000}, PollSeconds: 5, MaxInflight: 3, RuntimeRoles: []build.ContainerRole{build.RoleBuild}, PolicyPath: "/etc/rabiv/policy.json", Deployment: "/etc/rabiv/deployment.json", ReportDirectory: "/var/lib/rabiv/reports",
		Selections: []JobSelection{{Job: "build-linux", Subjects: []string{"dist/*.bin"}, Provenance: "artifacts-metadata.json"}}}
}

func TestConfigBoundsAndSelection(t *testing.T) {
	c := testConfig()
	b, _ := json.Marshal(c)
	p, err := DecodeConfig(b)
	if err != nil || p.Limits.MaxJobs != 128 || p.SelectionFor("build-linux") == nil || p.SelectionFor("unconfigured") != nil {
		t.Fatalf("config: %+v %v", p, err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Capture.MaxBytes = 897 << 20 }, func(c *Config) { c.Capture.MaxRecords = 100001 }, func(c *Config) { c.Capture.DurationSeconds = 0 },
		func(c *Config) { c.MaxInflight = 0 }, func(c *Config) { c.Limits.MaxStoreBytes = -1 }, func(c *Config) { c.Limits.FinalizationSeconds = -1 },
		func(c *Config) { c.Selections[0].Subjects = []string{"../escape"} }, func(c *Config) { c.RuntimeRoles = []build.ContainerRole{build.RoleBuild, build.RoleBuild} },
		func(c *Config) { c.PolicyPath = "/etc/rabiv/../secret" }, func(c *Config) { c.GitLab.ProjectID = "9/other" },
	} {
		c := testConfig()
		change(&c)
		if c.Validate() == nil {
			t.Fatalf("accepted invalid config: %+v", c)
		}
	}
}

func TestConfigStrictJSON(t *testing.T) {
	b, _ := json.Marshal(testConfig())
	for _, raw := range []string{strings.Replace(string(b), `"schema_version":1`, `"schema_version":2`, 1), strings.Replace(string(b), `"schema_version":1`, `"Schema_version":1`, 1), string(b) + `{}`, strings.Replace(string(b), `"schema_version":1`, `"schema_version":1,"schema_version":1`, 1), strings.Replace(string(b), `"schema_version":1`, `"unknown":1,"schema_version":1`, 1)} {
		if _, err := DecodeConfig([]byte(raw)); err == nil {
			t.Fatalf("accepted malformed config: %s", raw)
		}
	}
}

func TestClosedOperationsRejectPrivilegeParametersAndForeignShapes(t *testing.T) {
	for _, q := range []Request{
		{Version: ControlVersion, ID: "r", Operation: "exec", Session: "s"},
		{Version: ControlVersion, ID: "r", Operation: Assess, Session: "s", Job: "../job"},
		{Version: ControlVersion, ID: "r", Operation: Assess, Session: "s", Job: "job", Page: 1},
		{Version: ControlVersion, ID: "r", Operation: Cancel, Session: "s", Target: "other.service", Job: "job"},
		{Version: ControlVersion, ID: "r", Operation: AuthCheck, Session: "s"},
	} {
		if q.Validate() == nil {
			t.Fatalf("accepted invalid request: %+v", q)
		}
	}
}
