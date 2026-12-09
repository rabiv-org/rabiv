// Package monitor coordinates one finite session without holding acquisition credentials.
package monitor

import (
	"errors"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

const MaxConfigBytes = 1 << 20

var ErrConfig = errors.New("invalid monitor configuration")

type Config struct {
	SchemaVersion   int                   `json:"schema_version"`
	GitLab          GitLabConfig          `json:"gitlab"`
	HostID          string                `json:"host_id"`
	Capture         CaptureConfig         `json:"capture"`
	PollSeconds     int                   `json:"poll_interval_seconds"`
	MaxInflight     int                   `json:"max_inflight_jobs"`
	RuntimeRoles    []build.ContainerRole `json:"runtime_roles"`
	PolicyPath      string                `json:"policy_path"`
	Selections      []JobSelection        `json:"artifact_selection"`
	Deployment      string                `json:"deployment_profile"`
	ReportDirectory string                `json:"report_directory"`
	Limits          Limits                `json:"limits,omitempty"`
}

type GitLabConfig struct {
	Instance        string   `json:"instance"`
	ProjectID       string   `json:"project_id"`
	RunnerID        string   `json:"runner_id"`
	RunnerSystemID  string   `json:"runner_system_id"`
	ArtifactOrigins []string `json:"artifact_origins"`
}

type CaptureConfig struct {
	DurationSeconds   int   `json:"duration_seconds"`
	MaxBytes          int64 `json:"max_bytes"`
	MaxRecords        int   `json:"max_records"`
	CheckpointSeconds int   `json:"checkpoint_interval_seconds,omitempty"`
}

type JobSelection struct {
	Job        string   `json:"job"`
	Subjects   []string `json:"subjects"`
	Provenance string   `json:"provenance"`
	SBOM       string   `json:"sbom,omitempty"`
}

// Limits bound work across roles, independently of each object's existing limit.
type Limits struct {
	MaxJobs             int   `json:"max_jobs"`
	MaxOperations       int   `json:"max_operations"`
	MaxStoreBytes       int64 `json:"max_store_bytes"`
	FinalizationSeconds int   `json:"finalization_seconds"`
}

func (l Limits) Defaults() Limits {
	if l.MaxJobs == 0 {
		l.MaxJobs = 128
	}
	if l.MaxOperations == 0 {
		l.MaxOperations = 4096
	}
	if l.MaxStoreBytes == 0 {
		l.MaxStoreBytes = 64 << 30
	}
	if l.FinalizationSeconds == 0 {
		l.FinalizationSeconds = 300
	}
	return l
}

func DecodeConfig(b []byte) (Config, error) {
	var c Config
	if len(b) > MaxConfigBytes || jsoninput.Decode(b, &c, true) != nil {
		return c, ErrConfig
	}
	c.Limits = c.Limits.Defaults()
	if c.RuntimeRoles == nil {
		c.RuntimeRoles = []build.ContainerRole{build.RoleBuild}
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	if c.SchemaVersion != 1 || c.validateIdentity() != nil || c.Capture.Validate() != nil {
		return ErrConfig
	}
	if c.PollSeconds <= 0 || c.PollSeconds > 3600 || c.MaxInflight <= 0 || c.MaxInflight > 16 {
		return ErrConfig
	}
	if c.Limits.Defaults().validate(c.MaxInflight) != nil {
		return ErrConfig
	}
	return c.validateInputs()
}

func (c Config) validateIdentity() error {
	id := build.Identity{Provider: build.GitLab, Instance: c.GitLab.Instance, ProjectID: c.GitLab.ProjectID, JobID: c.GitLab.RunnerID}
	var budget correlate.TargetBudget
	if id.Validate() != nil || budget.Add(build.Context{Identity: id}) != nil || !strings.HasPrefix(id.Instance, "https://") || artifact.ValidateID(c.HostID) != nil || artifact.ValidateID(c.GitLab.RunnerSystemID) != nil || len(c.GitLab.ArtifactOrigins) > 16 {
		return ErrConfig
	}
	for _, origin := range c.GitLab.ArtifactOrigins {
		if !validArtifactOrigin(origin) {
			return ErrConfig
		}
	}
	return nil
}

func validArtifactOrigin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(raw, "\\\r\n\t ") {
		return false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		return err == nil && n > 0 && n <= 65535
	}
	return !strings.HasSuffix(u.Host, ":")
}

func (c CaptureConfig) Validate() error {
	if c.DurationSeconds <= 0 || c.DurationSeconds > 3600 || correlate.CheckCaptureLimits(c.MaxBytes, c.MaxRecords) != nil || c.CheckpointSeconds < 0 || c.CheckpointSeconds > 3600 {
		return ErrConfig
	}
	return nil
}

// CheckpointInterval caps scheduled work at 24 requests and never schedules a
// checkpoint more frequently than every five seconds. Zero keeps it disabled.
func (c CaptureConfig) CheckpointInterval() time.Duration {
	if c.CheckpointSeconds == 0 {
		return 0
	}
	return time.Duration(max(c.CheckpointSeconds, 5, (c.DurationSeconds+23)/24)) * time.Second
}

func (l Limits) validate(inflight int) error {
	if l.MaxJobs < inflight || l.MaxJobs > 1024 || l.MaxOperations < l.MaxJobs || l.MaxOperations > 32768 || l.MaxStoreBytes < correlate.MaxEvidenceBytes || l.MaxStoreBytes > 1<<40 || l.FinalizationSeconds <= 0 || l.FinalizationSeconds > 3600 {
		return ErrConfig
	}
	return nil
}

func (c Config) validateInputs() error {
	for _, p := range []string{c.PolicyPath, c.Deployment, c.ReportDirectory} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" || len(p) > 4096 || !utf8.ValidString(p) || strings.ContainsAny(p, "\x00\r\n") {
			return ErrConfig
		}
	}
	if len(c.RuntimeRoles) == 0 || len(c.RuntimeRoles) > 5 || len(c.Selections) > 128 {
		return ErrConfig
	}
	for i, role := range c.RuntimeRoles {
		if !slices.Contains([]build.ContainerRole{build.RoleBuild, build.RolePredefined, build.RoleCacheInit, build.RoleService, build.RoleUnknown}, role) || slices.Contains(c.RuntimeRoles[:i], role) {
			return ErrConfig
		}
	}
	return c.validateSelections()
}

func (c Config) validateSelections() error {
	seen := map[string]bool{}
	for _, s := range c.Selections {
		if !text(s.Job, 1024) || seen[s.Job] || s.Selection().Validate() != nil {
			return ErrConfig
		}
		seen[s.Job] = true
	}
	return nil
}

func (s JobSelection) Selection() ingest.Selection {
	return ingest.Selection{Subjects: s.Subjects, Provenance: s.Provenance, SBOM: s.SBOM}
}

func (c Config) SelectionFor(name string) *ingest.Selection {
	for _, s := range c.Selections {
		if s.Job == name {
			selection := s.Selection()
			return &selection
		}
	}
	return nil
}

func text(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}
