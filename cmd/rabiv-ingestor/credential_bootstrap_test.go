package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

const bootstrapCanary = "synthetic-bootstrap-sensitive-value"

// Only this test executable accepts these child requests. Production still
// requires the trusted input, role identity and channel checks before reading FD3.
func TestMain(m *testing.M) {
	if len(os.Args) == 6 && os.Args[1] == "fetch-session-child" && os.Args[2] == "--request" && os.Args[4] == "--credential-fd" && os.Args[5] == "3" {
		os.Exit(bootstrapProbeChild(os.Args[3]))
	}
	os.Exit(m.Run())
}

func bootstrapProbeChild(request string) int {
	for _, key := range []string{"CREDENTIALS_DIRECTORY", "GITLAB_TOKEN", "SSH_AUTH_SOCK"} {
		if os.Getenv(key) != "" {
			return 2
		}
	}
	token, err := credential(3)
	defer clear(token)
	if err != nil || string(token) != bootstrapCanary {
		return 2
	}
	if ready, ok := strings.CutPrefix(request, "cancel:"); ok {
		if os.WriteFile(ready, []byte("ready"), 0600) != nil {
			return 2
		}
		time.Sleep(10 * time.Second)
		return 2
	}
	switch request {
	case "success":
		if json.NewEncoder(os.Stdout).Encode(launcher.FetchACK{ArtifactAccess: "UNVERIFIED"}) != nil {
			return 2
		}
		return 0
	case "explicit-failure":
		if json.NewEncoder(os.Stdout).Encode(launcher.FetchACK{Code: "AUTHENTICATION_FAILED"}) != nil {
			return 2
		}
	case "partial-fetch":
		ref := artifact.ObjectReference{ID: "metadata", Digest: acquire.Hash([]byte("committed metadata"))}
		if json.NewEncoder(os.Stdout).Encode(launcher.FetchACK{State: "FAILED", Code: "INPUT_UNAVAILABLE", Refs: &ingest.FetchRefs{Collector: ref}}) != nil {
			return 2
		}
	case "partial-output":
		_, _ = io.WriteString(os.Stdout, `{"code":`)
	case "silent-failure":
	default:
		return 2
	}
	_, _ = fmt.Fprint(os.Stderr, bootstrapCanary)
	return 1
}

func TestFetchBootstrapPreACKFailureIsExplicitAndSanitized(t *testing.T) {
	for _, command := range []string{"fetch-session", "fetch-session-child"} {
		t.Run(command, func(t *testing.T) {
			args := []string{command, "--request", filepath.Join(t.TempDir(), bootstrapCanary)}
			if command == "fetch-session-child" {
				args = append(args, "--credential-fd", "3")
			}
			var out bytes.Buffer
			err := run(context.Background(), args, &out)
			if !errors.Is(err, monitor.ErrRequest) {
				t.Fatalf("lost request failure classification: %v", err)
			}
			var ack launcher.FetchACK
			if jsoninput.Decode(out.Bytes(), &ack, true) != nil || ack != (launcher.FetchACK{Code: "FETCH_REQUEST_INVALID"}) {
				t.Fatalf("pre-ACK failure was not explicit: output=%q err=%v", out.String(), err)
			}
			if strings.Contains(out.String()+err.Error(), bootstrapCanary) {
				t.Fatal("untrusted request value leaked into diagnostics")
			}
		})
	}
}

func TestCredentialRelayPreservesSingleACKAndSanitizedFailure(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		request, code string
		success       bool
	}{
		{"success", "", true},
		{"explicit-failure", "AUTHENTICATION_FAILED", false},
		{"partial-fetch", "INPUT_UNAVAILABLE", false},
		{"silent-failure", "FETCH_CHILD_FAILED", false},
	} {
		t.Run(tc.request, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var out bytes.Buffer
			err := relayCredential(ctx, executable, tc.request, []byte(bootstrapCanary), &out)
			if (err == nil) != tc.success {
				t.Fatalf("relay exit classification changed: %v", err)
			}
			var ack launcher.FetchACK
			if jsoninput.Decode(out.Bytes(), &ack, true) != nil || ack.Code != tc.code || tc.success && ack.ArtifactAccess != "UNVERIFIED" {
				t.Fatalf("missing/duplicate/incorrect terminal ACK: %q", out.String())
			}
			if tc.request == "partial-fetch" && (ack.Refs == nil || ack.Refs.Collector.ID != "metadata" || ack.Refs.Collector.Digest != acquire.Hash([]byte("committed metadata")) || ack.State != "FAILED") {
				t.Fatal("lost an independently committed partial reference")
			}
			if strings.Contains(out.String(), bootstrapCanary) || err != nil && strings.Contains(err.Error(), bootstrapCanary) {
				t.Fatal("credential or child stderr leaked")
			}
		})
	}
	t.Run("partial-output-remains-invalid", func(t *testing.T) {
		var out bytes.Buffer
		err := relayCredential(context.Background(), executable, "partial-output", []byte(bootstrapCanary), &out)
		if err == nil || out.String() != `{"code":` {
			t.Fatal("partial output was hidden or followed by a fabricated terminal ACK")
		}
	})
	t.Run("start-failure", func(t *testing.T) {
		var out bytes.Buffer
		err := relayCredential(context.Background(), filepath.Join(t.TempDir(), bootstrapCanary), "success", []byte(bootstrapCanary), &out)
		var ack launcher.FetchACK
		if err == nil || jsoninput.Decode(out.Bytes(), &ack, true) != nil || ack.Code != "FETCH_CHILD_START_FAILED" {
			t.Fatalf("missing start failure ACK: %q %v", out.String(), err)
		}
		if strings.Contains(out.String()+err.Error(), bootstrapCanary) {
			t.Fatal("child start diagnostics leaked untrusted data")
		}
	})
}

func TestFetchFailurePreservesCausesWithoutPrintingSensitiveDetails(t *testing.T) {
	cause := errors.New(bootstrapCanary)
	var out bytes.Buffer
	err := fetchFailure(&out, "FETCH_CREDENTIAL_LOAD_FAILED", cause)
	if !errors.Is(err, cause) || strings.Contains(err.Error()+out.String(), bootstrapCanary) {
		t.Fatal("lost error classification or leaked diagnostic details")
	}
	err = fetchFailure(failedWriter{err: io.ErrClosedPipe}, "FETCH_CREDENTIAL_LOAD_FAILED", cause)
	if !errors.Is(err, cause) || !errors.Is(err, io.ErrClosedPipe) || strings.Contains(err.Error(), bootstrapCanary) {
		t.Fatal("lost output failure or exposed sensitive cause")
	}
}

func TestCredentialRelayCancellationPreservesCauseAndTerminalFailure(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := filepath.Join(t.TempDir(), "ready")
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- relayCredential(ctx, executable, "cancel:"+ready, []byte(bootstrapCanary), &out) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if b, err := os.ReadFile(ready); err == nil && string(b) == "ready" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child did not receive its credential before cancellation")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("credential relay did not terminate")
	}
	var ack launcher.FetchACK
	if !errors.Is(err, context.Canceled) || jsoninput.Decode(out.Bytes(), &ack, true) != nil || ack.Code != "FETCH_CHILD_FAILED" {
		t.Fatalf("cancellation lost cause or terminal failure: %q %v", out.String(), err)
	}
}
