package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rabiv-org/rabiv/internal/adapters/gitlab"
	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
)

func TestLoadedCredentialReaderPinsTypeOwnerModeAndSize(t *testing.T) {
	dir := t.TempDir()
	r, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if err = os.WriteFile(filepath.Join(dir, "gitlab-api"), []byte("synthetic-token"), 0400); err != nil {
		t.Fatal(err)
	}
	b, err := readLoadedCredential(r)
	if err != nil || string(b) != "synthetic-token" {
		t.Fatalf("private credential read: %v", err)
	}
	clear(b)
	if err = os.Chmod(filepath.Join(dir, "gitlab-api"), 0444); err != nil {
		t.Fatal(err)
	}
	if _, err = readLoadedCredential(r); err == nil {
		t.Fatal("accepted public credential")
	}
	if err = os.Remove(filepath.Join(dir, "gitlab-api")); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "target"), []byte("synthetic-token"), 0400); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink("target", filepath.Join(dir, "gitlab-api")); err != nil {
		t.Fatal(err)
	}
	if _, err = readLoadedCredential(r); err == nil {
		t.Fatal("followed credential symlink")
	}
	if err = os.Remove(filepath.Join(dir, "gitlab-api")); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "gitlab-api"), []byte(strings.Repeat("x", 4097)), 0400); err != nil {
		t.Fatal(err)
	}
	if _, err = readLoadedCredential(r); err == nil {
		t.Fatal("accepted oversized credential")
	}
}

func TestSessionFailureClassificationDoesNotInventProducerFailure(t *testing.T) {
	if got := apiFailureCode(errors.New("synthetic storage failure")); got != "STORAGE_OR_RUNTIME_ERROR" {
		t.Fatal(got)
	}
	if got := apiFailureCode(&gitlab.APIError{Status: 403}); got != "AUTHORIZATION_DENIED" {
		t.Fatal(got)
	}
	ci := &boundCI{failure: gitlab.ErrUnavailable}
	ack := launcher.FetchACK{State: "FINALIZED"}
	completeFetchACK(&ack, ci, nil)
	if ack.State != "FAILED" || ack.Code != "INPUT_UNAVAILABLE" {
		t.Fatalf("producer failure: %+v", ack)
	}
	completeFetchACK(&ack, ci, errors.New("commit failed"))
	if ack.Code != "COMMIT_FAILED" {
		t.Fatal("storage failure hidden by producer state")
	}
}

func TestPrivateFetchShapeRejectsNonJobAndForeignProject(t *testing.T) {
	c := monitor.Config{GitLab: monitor.GitLabConfig{Instance: "https://gitlab.example", ProjectID: "9"}}
	if err := validateFetchInput(launcher.FetchInput{ID: "x", Operation: monitor.Discover, Page: 1}, c); err != nil {
		t.Fatal(err)
	}
	for _, in := range []launcher.FetchInput{{ID: "x", Operation: monitor.Discover, Page: 0}, {ID: "x", Operation: monitor.FetchJob}, {ID: "x", Operation: "exec"}} {
		if validateFetchInput(in, c) == nil {
			t.Fatalf("invalid private request: %+v", in)
		}
	}
	t.Setenv("CREDENTIALS_DIRECTORY", t.TempDir())
	if _, err := readSystemdCredential(); err == nil || strings.Contains(err.Error(), "synthetic-token") {
		t.Fatal("accepted non-systemd directory or leaked input")
	}
}
