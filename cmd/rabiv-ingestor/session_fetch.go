package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/rabiv-org/rabiv/internal/adapters/gitlab"
	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	input "github.com/rabiv-org/rabiv/internal/adapters/storage/input"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/platform/process"
	"golang.org/x/sys/unix"
)

// fetchStores preserves the established identity/writer-before-credential order.
func fetchStores(collector, worker, finalizer string) (*input.Store, *input.Store, *input.Store, error) {
	cc, err := input.LoadConfig(collector)
	if err != nil {
		return nil, nil, nil, err
	}
	wc, err := input.LoadConfig(worker)
	if err != nil {
		return nil, nil, nil, err
	}
	fc, err := input.LoadConfig(finalizer)
	if err != nil {
		return nil, nil, nil, err
	}
	if err = checkFetchChannels(cc, wc, fc); err != nil {
		return nil, nil, nil, err
	}
	if err = process.Check(cc.WriterUID, cc.WriterGID, []int{cc.ReaderGID, wc.ReaderGID, fc.ReaderGID}); err != nil {
		return nil, nil, nil, err
	}
	c, err := input.OpenWriter(cc)
	if err != nil {
		return nil, nil, nil, err
	}
	w, err := input.OpenWriter(wc)
	if err != nil {
		_ = c.Close()
		return nil, nil, nil, err
	}
	f, err := input.OpenWriter(fc)
	if err != nil {
		_ = w.Close()
		_ = c.Close()
		return nil, nil, nil, err
	}
	return c, w, f, nil
}

func readSystemdCredential() ([]byte, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if !strings.HasPrefix(dir, "/run/credentials/") || filepath.Clean(dir) != dir {
		return nil, errors.New("encrypted credential was not loaded")
	}
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("credential directory unavailable")
	}
	r := os.NewFile(uintptr(fd), "loaded-credential-directory")
	defer func() { _ = r.Close() }()
	return readLoadedCredential(r)
}

func readLoadedCredential(r *os.File) ([]byte, error) {
	fd, err := unix.Openat(int(r.Fd()), "gitlab-api", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("credential unavailable")
	}
	f := os.NewFile(uintptr(fd), "loaded-credential")
	defer func() { _ = f.Close() }()
	i, err := f.Stat()
	if err != nil || !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 || int(i.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, errors.New("unsafe loaded credential")
	}
	b, err := acquire.ReadLimit(f, 4096)
	if err != nil {
		clear(b)
		return nil, errors.New("credential read failed")
	}
	return b, nil
}

// boundCI refreshes runner/source claims before fetching. The final Context is
// checked again because separate HTTP reads are not a provider-side transaction.
type boundCI struct {
	client   *gitlab.Client
	config   monitor.Config
	expected acquire.DiscoveredJob
	latest   *acquire.DiscoveredJob
	failure  error
}

func (b *boundCI) Job(ctx context.Context, id build.Identity) (result build.Context, raw []byte, err error) {
	defer func() {
		if err != nil {
			b.failure = err
		}
	}()
	j, err := b.client.DiscoverJob(ctx, id)
	if err != nil {
		return build.Context{}, nil, err
	}
	b.latest = &j
	if !j.Build.Consistent(b.expected.Build) || j.RunnerID != b.config.GitLab.RunnerID || j.RunnerSystemID != b.config.GitLab.RunnerSystemID {
		return build.Context{}, nil, gitlab.ErrInvalid
	}
	c, raw, err := b.client.Job(ctx, id)
	if err == nil && !c.Consistent(j.Build) {
		return c, nil, gitlab.ErrInvalid
	}
	return c, raw, err
}

func (b *boundCI) Artifacts(ctx context.Context, id build.Identity) ([]byte, error) {
	binary, err := b.client.Artifacts(ctx, id)
	if err != nil {
		b.failure = err
	}
	return binary, err
}

func runFetchSessionChild(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 4 || args[2] != "--credential-fd" || args[3] != "3" {
		return fetchFailure(out, "FETCH_REQUEST_INVALID", monitor.ErrRequest)
	}
	var in launcher.FetchInput
	if err := launcher.ReadRoleInput(args[:2], &in); err != nil {
		return fetchFailure(out, "FETCH_REQUEST_INVALID", err)
	}
	c, err := in.Config()
	if err != nil {
		return fetchFailure(out, "FETCH_CONFIG_INVALID", err)
	}
	if err = validateFetchInput(in, c); err != nil {
		return fetchFailure(out, "FETCH_REQUEST_INVALID", err)
	}
	collector, worker, finalizer, err := fetchStores(in.CollectorChannel, in.WorkerChannel, in.FinalizerChannel)
	if err != nil {
		return fetchFailure(out, "FETCH_CHANNEL_SETUP_FAILED", err)
	}
	defer func() { _ = finalizer.Close(); _ = worker.Close(); _ = collector.Close() }()
	token, err := credential(3)
	if err != nil {
		return fetchFailure(out, "FETCH_CREDENTIAL_PIPE_FAILED", err)
	}
	defer clear(token)
	client, err := gitlab.New(gitlab.Config{Instance: c.GitLab.Instance, ArtifactOrigins: c.GitLab.ArtifactOrigins, Timeout: 2 * time.Minute, MaxMetadata: 1 << 20, MaxArchive: 32 << 20}, token, nil)
	if err != nil {
		return fetchFailure(out, "FETCH_CLIENT_SETUP_FAILED", err)
	}
	defer client.Close()
	ack, operationErr := sessionFetch(ctx, client, ingest.FetchChannels{Collector: collector, Worker: worker, Finalizer: finalizer}, c, in)
	if operationErr != nil && ack.Code == "" {
		ack.Code = apiFailureCode(operationErr)
	}
	if delay, retry := gitlab.RetryDelay(operationErr); retry {
		ack.RetrySeconds = int(delay / time.Second)
	}
	return errors.Join(operationErr, json.NewEncoder(out).Encode(ack))
}

func sessionFetch(ctx context.Context, client *gitlab.Client, channels ingest.FetchChannels, c monitor.Config, in launcher.FetchInput) (launcher.FetchACK, error) {
	switch in.Operation {
	case monitor.Discover:
		page, err := client.Jobs(ctx, c.GitLab.ProjectID, in.Page)
		if err != nil {
			return launcher.FetchACK{}, err
		}
		return launcher.FetchACK{Page: &page}, nil
	case monitor.AuthCheck:
		return sessionAuthCheck(ctx, client, c)
	case monitor.FetchJob:
		return sessionAcquire(ctx, client, channels, c, in)
	default:
		return launcher.FetchACK{}, monitor.ErrRequest
	}
}

func sessionAuthCheck(ctx context.Context, client *gitlab.Client, c monitor.Config) (launcher.FetchACK, error) {
	var ack launcher.FetchACK
	page, err := client.Jobs(ctx, c.GitLab.ProjectID, 1)
	if err != nil {
		return ack, err
	}
	ack.ArtifactAccess = "UNVERIFIED"
	for _, j := range page.Jobs {
		if c.SelectionFor(j.Name) != nil && j.Terminal() {
			if _, err := client.Artifacts(ctx, j.Build.Identity); err == nil {
				ack.ArtifactAccess = "VERIFIED"
			} else {
				var api *gitlab.APIError
				if errors.As(err, &api) && (api.Status == 401 || api.Status == 403) {
					ack.ArtifactAccess = "DENIED"
					return ack, err
				}
				ack.ArtifactAccess = "UNAVAILABLE"
			}
			break
		}
	}
	return ack, nil
}

func sessionAcquire(ctx context.Context, client *gitlab.Client, channels ingest.FetchChannels, c monitor.Config, in launcher.FetchInput) (launcher.FetchACK, error) {
	var ack launcher.FetchACK
	if in.Job == nil || in.Job.Validate() != nil || in.Job.Build.Identity.Instance != c.GitLab.Instance || in.Job.Build.Identity.ProjectID != c.GitLab.ProjectID {
		return ack, monitor.ErrRequest
	}
	ci := &boundCI{client: client, config: c, expected: *in.Job}
	ack.State = "FINALIZED"
	if c.SelectionFor(in.Job.Name) == nil {
		ref, err := ingest.FetchMetadata(ctx, ci, channels.Collector, in.ID, in.Job.Build.Identity, time.Now().UTC(), 2*time.Minute)
		if ref != (artifact.ObjectReference{}) {
			refs := ingest.FetchRefs{Collector: ref}
			ack.Refs = &refs
		}
		ack.Job = ci.latest
		completeFetchACK(&ack, ci, err)
		return ack, err
	}
	refs, err := ingest.FetchTo(ctx, ci, channels, in.ID, in.Job.Build.Identity, time.Now().UTC(), 32<<20, 2*time.Minute)
	if refs != (ingest.FetchRefs{}) {
		ack.Refs = &refs
	}
	ack.Job = ci.latest
	completeFetchACK(&ack, ci, err)
	return ack, err
}

func completeFetchACK(ack *launcher.FetchACK, ci *boundCI, err error) {
	if ci.failure != nil {
		ack.State = "FAILED"
		ack.Code = apiFailureCode(ci.failure)
	}
	if err != nil {
		ack.Code = "COMMIT_FAILED"
	}
}

func validateFetchInput(in launcher.FetchInput, c monitor.Config) error {
	if artifact.ValidateID(in.ID) != nil {
		return monitor.ErrRequest
	}
	switch in.Operation {
	case monitor.Discover:
		if in.Page <= 0 || in.Page > 1000 || in.Job != nil {
			return monitor.ErrRequest
		}
	case monitor.AuthCheck:
		if in.Page != 0 || in.Job != nil {
			return monitor.ErrRequest
		}
	case monitor.FetchJob:
		if in.Page != 0 || in.Job == nil || in.Job.Validate() != nil || in.Job.Build.Identity.Instance != c.GitLab.Instance || in.Job.Build.Identity.ProjectID != c.GitLab.ProjectID {
			return monitor.ErrRequest
		}
	default:
		return monitor.ErrRequest
	}
	return nil
}

func apiFailureCode(err error) string {
	var api *gitlab.APIError
	if errors.As(err, &api) {
		switch api.Status {
		case 401:
			return "AUTHENTICATION_FAILED"
		case 403:
			return "AUTHORIZATION_DENIED"
		case 404:
			return "INPUT_UNAVAILABLE"
		case 429:
			return "RATE_LIMITED"
		}
	}
	if errors.Is(err, gitlab.ErrInvalid) {
		return "INVALID_INPUT"
	}
	if errors.Is(err, gitlab.ErrRedirect) {
		return "UNSUPPORTED_REDIRECT"
	}
	if errors.Is(err, gitlab.ErrUnavailable) {
		return "INPUT_UNAVAILABLE"
	}
	if errors.Is(err, monitor.ErrRequest) {
		return "INVALID_REQUEST"
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "CANCELED"
	}
	return "STORAGE_OR_RUNTIME_ERROR"
}
