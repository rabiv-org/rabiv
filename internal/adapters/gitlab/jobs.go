package gitlab

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

// APIError exposes only a status and bounded retry delay, never a URL or body.
// It retains the existing acquisition-unavailable classification.
type APIError struct {
	Status     int
	RetryAfter time.Duration
}

func (e *APIError) Error() string { return "GitLab API status " + strconv.Itoa(e.Status) }
func (e *APIError) Unwrap() error { return ErrUnavailable }

type projectMetadata struct {
	ID     json.Number `json:"id"`
	Path   string      `json:"path_with_namespace"`
	WebURL string      `json:"web_url"`
}

type jobMetadata struct {
	ID         json.Number `json:"id"`
	Name       string      `json:"name"`
	Status     string      `json:"status"`
	Ref        string      `json:"ref"`
	CreatedAt  *time.Time  `json:"created_at"`
	StartedAt  *time.Time  `json:"started_at"`
	FinishedAt *time.Time  `json:"finished_at"`
	Commit     struct {
		ID string `json:"id"`
	} `json:"commit"`
	Pipeline struct {
		ID        json.Number `json:"id"`
		ProjectID json.Number `json:"project_id"`
		SHA       string      `json:"sha"`
	} `json:"pipeline"`
	Runner *struct {
		ID json.Number `json:"id"`
	} `json:"runner"`
	RunnerManager *struct {
		SystemID string `json:"system_id"`
	} `json:"runner_manager"`
}

func (c *Client) discoveryGet(ctx context.Context, path string, out any) (int, error) {
	r, err := c.get(ctx, c.cfg.Instance+"/api/v4/"+path, true)
	if err != nil {
		return 0, err
	}
	defer func() { _ = r.Body.Close() }()
	if r.StatusCode != http.StatusOK {
		delay, _ := strconv.Atoi(r.Header.Get("Retry-After"))
		if delay < 0 || delay > 60 {
			delay = 60
		}
		return 0, &APIError{Status: r.StatusCode, RetryAfter: time.Duration(delay) * time.Second}
	}
	b, err := acquire.ReadLimit(r.Body, c.cfg.MaxMetadata)
	if err != nil || jsoninput.Decode(b, out, false) != nil {
		return 0, ErrInvalid
	}
	next := 0
	if raw := r.Header.Get("X-Next-Page"); raw != "" {
		next, err = strconv.Atoi(raw)
		if err != nil || next <= 0 || next > 1000 {
			return 0, ErrInvalid
		}
	}
	return next, nil
}

func (c *Client) discoveryProject(ctx context.Context, id string) (projectMetadata, error) {
	var p projectMetadata
	if (build.Identity{Provider: build.GitLab, Instance: c.cfg.Instance, ProjectID: id, JobID: "1"}).Validate() != nil {
		return p, ErrInvalid
	}
	_, err := c.discoveryGet(ctx, "projects/"+id, &p)
	if err != nil {
		return p, err
	}
	if string(p.ID) != id || p.Path == "" || p.WebURL != c.cfg.Instance+"/"+p.Path {
		return p, ErrInvalid
	}
	return p, nil
}

func (m jobMetadata) project(instance string, p projectMetadata) (acquire.DiscoveredJob, error) {
	j := acquire.DiscoveredJob{Build: build.Context{
		Identity:   build.Identity{Provider: build.GitLab, Instance: instance, ProjectID: string(p.ID), JobID: string(m.ID)},
		PipelineID: string(m.Pipeline.ID),
		Source:     &build.SourceRevision{RepositoryURI: p.WebURL, CommitSHA: m.Commit.ID, Ref: m.Ref},
	}, Name: m.Name, Status: m.Status, CreatedAt: m.CreatedAt, StartedAt: m.StartedAt, FinishedAt: m.FinishedAt}
	if m.Runner != nil {
		j.RunnerID = string(m.Runner.ID)
	}
	if m.RunnerManager != nil {
		j.RunnerSystemID = m.RunnerManager.SystemID
	}
	if string(m.Pipeline.ProjectID) != string(p.ID) || m.Pipeline.SHA != "" && m.Pipeline.SHA != m.Commit.ID || j.Validate() != nil {
		return j, ErrInvalid
	}
	var budget correlate.TargetBudget
	if budget.Add(j.Build) != nil {
		return j, ErrInvalid
	}
	return j, nil
}

// Jobs lists all statuses, including terminal jobs. Each poll starts at page 1;
// callers deduplicate complete identities and explicitly bound pagination churn.
// Only numeric X-Next-Page is honored; remote Link URLs are never followed.
func (c *Client) Jobs(ctx context.Context, projectID string, page int) (acquire.DiscoveryPage, error) {
	var result acquire.DiscoveryPage
	if page <= 0 || page > 1000 {
		return result, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	p, err := c.discoveryProject(ctx, projectID)
	if err != nil {
		return result, err
	}
	var rows []jobMetadata
	next, err := c.discoveryGet(ctx, "projects/"+projectID+"/jobs?per_page="+strconv.Itoa(acquire.DiscoveryPageSize)+"&order_by=id&sort=desc&page="+strconv.Itoa(page), &rows)
	if err != nil {
		return result, err
	}
	if rows == nil || len(rows) > acquire.DiscoveryPageSize || next != 0 && next <= page {
		return result, ErrInvalid
	}
	result = acquire.DiscoveryPage{Jobs: []acquire.DiscoveredJob{}, NextPage: next}
	seen := map[build.Identity]bool{}
	for _, row := range rows {
		j, err := row.project(c.cfg.Instance, p)
		if err != nil || seen[j.Build.Identity] {
			return acquire.DiscoveryPage{}, ErrInvalid
		}
		seen[j.Build.Identity] = true
		result.Jobs = append(result.Jobs, j)
	}
	return result, nil
}

// DiscoverJob refreshes a registered job without inventing missing runner or time claims.
func (c *Client) DiscoverJob(ctx context.Context, id build.Identity) (acquire.DiscoveredJob, error) {
	var zero acquire.DiscoveredJob
	if id.Validate() != nil || id.Instance != c.cfg.Instance {
		return zero, ErrInvalid
	}
	p, err := c.discoveryProject(ctx, id.ProjectID)
	if err != nil {
		return zero, err
	}
	var row jobMetadata
	if _, err = c.discoveryGet(ctx, "projects/"+id.ProjectID+"/jobs/"+id.JobID, &row); err != nil {
		return zero, err
	}
	j, err := row.project(c.cfg.Instance, p)
	if err != nil || j.Build.Identity != id {
		return zero, ErrInvalid
	}
	return j, nil
}

// RetryDelay distinguishes retryable API failures from authentication and authorization.
func RetryDelay(err error) (time.Duration, bool) {
	var api *APIError
	if !errors.As(err, &api) {
		return 0, false
	}
	if api.Status == http.StatusTooManyRequests {
		return max(api.RetryAfter, time.Second), true
	}
	return time.Second, api.Status >= 500 && api.Status <= 599
}
