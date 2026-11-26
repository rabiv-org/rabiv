package gitlab

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const discoveredRow = `{"id":21,"name":"build-linux","status":"success","created_at":"2026-11-26T01:00:00Z","started_at":"2026-11-26T01:00:01Z","finished_at":"2026-11-26T01:00:02Z","ref":"topic","commit":{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"pipeline":{"id":37,"project_id":9},"runner":{"id":12},"runner_manager":{"system_id":"s_test"},"unknown_extension":"not projected"}`

func discoveryServer(t *testing.T, status int, next, rows string) *Client {
	t.Helper()
	var origin string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != "synthetic-token" {
			t.Error("missing credential")
		}
		if r.URL.Path == "/api/v4/projects/9" {
			_, _ = fmt.Fprintf(w, `{"id":9,"path_with_namespace":"team/project","web_url":%q}`, origin+"/team/project")
			return
		}
		if r.URL.Query().Get("scope") != "" || r.URL.Query().Get("page") != "1" {
			t.Error("incorrect discovery query")
		}
		w.Header().Set("X-Next-Page", next)
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, rows)
	}))
	t.Cleanup(s.Close)
	origin = s.URL
	return clientFor(t, s)
}

func TestDiscoveryIncludesTerminalJobsAndActualTimes(t *testing.T) {
	c := discoveryServer(t, 200, "2", "["+discoveredRow+"]")
	page, err := c.Jobs(context.Background(), "9", 1)
	if err != nil || page.NextPage != 2 || len(page.Jobs) != 1 {
		t.Fatalf("page: %+v %v", page, err)
	}
	j := page.Jobs[0]
	if !j.Terminal() || j.StartedAt == nil || j.FinishedAt == nil || j.RunnerID != "12" || j.RunnerSystemID != "s_test" || j.Build.Identity.ProjectID != "9" {
		t.Fatalf("claims: %+v", j)
	}
}

func TestDiscoveryUnknownTimeAndRunnerRemainUnknown(t *testing.T) {
	row := strings.ReplaceAll(discoveredRow, `"started_at":"2026-11-26T01:00:01Z"`, `"started_at":null`)
	row = strings.ReplaceAll(row, `"runner_manager":{"system_id":"s_test"}`, `"runner_manager":null`)
	c := discoveryServer(t, 200, "", "["+row+"]")
	page, err := c.Jobs(context.Background(), "9", 1)
	if err != nil || page.Jobs[0].StartedAt != nil || page.Jobs[0].RunnerSystemID != "" {
		t.Fatalf("invented metadata: %+v %v", page, err)
	}
}

func TestDiscoveryRejectsInvalidPagesAndClaims(t *testing.T) {
	for _, tc := range []struct{ name, next, rows string }{
		{"duplicate", "", "[" + discoveredRow + "," + discoveredRow + "]"},
		{"cross_project", "", "[" + strings.ReplaceAll(discoveredRow, `"project_id":9`, `"project_id":10`) + "]"},
		{"backward_page", "1", "[]"},
		{"url_cursor", "https://unapproved.example/token", "[]"},
		{"contradictory_times", "", "[" + strings.ReplaceAll(discoveredRow, "01:00:02Z", "01:00:00Z") + "]"},
		{"malformed", "", "["},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := discoveryServer(t, 200, tc.next, tc.rows).Jobs(context.Background(), "9", 1); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted invalid discovery: %v", err)
			}
		})
	}
}

func TestDiscoveryStatusClassificationAndNoSecretErrors(t *testing.T) {
	for _, status := range []int{401, 403, 404, 429, 500} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			_, err := discoveryServer(t, status, "", "synthetic-token signed-url=secret").Jobs(context.Background(), "9", 1)
			var api *APIError
			if !errors.As(err, &api) || api.Status != status || !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "synthetic-token") {
				t.Fatalf("classification/redaction: %v", err)
			}
			delay, retry := RetryDelay(err)
			if retry != (status == 429 || status == 500) || status == 429 && delay != 2*time.Second {
				t.Fatalf("retry: %v %v", delay, retry)
			}
		})
	}
}

func TestArtifactStatusRetainsUnavailableClassification(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "secret-provider-body")
	}))
	defer s.Close()
	c := clientFor(t, s)
	_, err := c.Artifacts(context.Background(), identity(s.URL))
	var api *APIError
	if !errors.As(err, &api) || api.Status != 403 || !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "secret-provider-body") {
		t.Fatalf("artifact classification: %v", err)
	}
}
