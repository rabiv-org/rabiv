package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"golang.org/x/sys/unix"
)

func TestPresentationHelpNeedsNoDeploymentOrIdentity(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"monitor", "--help"}, {"auth", "configure", "--help"}, {"policy", "validate", "--help"}, {"watch", "--help"}, {"report", "--help"}, {"report", "list", "--help"}, {"report", "show", "--help"}} {
		var out bytes.Buffer
		if err := run(context.Background(), args, &out); err != nil || !strings.Contains(out.String(), "Usage:") || strings.Contains(out.String(), "internal-launcher") {
			t.Fatalf("help %v: %v %s", args, err, &out)
		}
	}
}

func TestUISubprocess(t *testing.T) {
	index := -1
	for i, arg := range os.Args {
		if arg == "--" {
			index = i
			break
		}
	}
	if index < 0 || len(os.Args) <= index+1 {
		return
	}
	switch os.Args[index+1] {
	case "wait":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT)
		defer stop()
		_, _ = fmt.Fprintln(os.Stdout, "READY")
		<-ctx.Done()
		_, _ = fmt.Fprintln(os.Stdout, "DETACHED")
		os.Exit(0)
	case "fail":
		os.Exit(1)
	case "authority":
		if os.Getenv("SYNTHETIC_TOKEN") != "" || os.Getenv("SSH_AUTH_SOCK") != "" {
			os.Exit(2)
		}
		dev, _ := strconv.ParseUint(os.Args[index+2], 10, 64)
		ino, _ := strconv.ParseUint(os.Args[index+3], 10, 64)
		files, _ := os.ReadDir("/proc/self/fd")
		for _, entry := range files {
			fd, _ := strconv.Atoi(entry.Name())
			var s unix.Stat_t
			if unix.Fstat(fd, &s) == nil && uint64(s.Dev) == dev && s.Ino == ino {
				os.Exit(3)
			}
		}
		_, _ = fmt.Fprintln(os.Stdout, "NO_INHERITED_AUTHORITY")
		os.Exit(0)
	}
}

type readyOutput struct {
	buffer bytes.Buffer
	ready  chan struct{}
	once   sync.Once
}

func (w *readyOutput) Write(b []byte) (int, error) {
	n, err := w.buffer.Write(b)
	if strings.Contains(w.buffer.String(), "READY") {
		w.once.Do(func() { close(w.ready) })
	}
	return n, err
}

func (w *readyOutput) String() string { return w.buffer.String() }

func TestUISubprocessCancellationAndFailureExit(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out := &readyOutput{ready: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- executeUIAt(ctx, executable, []string{"-test.run=^TestUISubprocess$", "--", "wait"}, out)
	}()
	select {
	case <-out.ready:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("UI child not ready")
	}
	cancel()
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("viewer child not reaped")
	}
	if err != nil || !strings.Contains(out.String(), "DETACHED") {
		t.Fatal("detach lost clean child exit", err)
	}
	if err = executeUIAt(t.Context(), executable, []string{"-test.run=^TestUISubprocess$", "--", "fail"}, &bytes.Buffer{}); !errors.Is(err, presentation.ErrReported) {
		t.Fatal("child failure did not preserve nonzero status", err)
	}
}

func TestUISubprocessCannotInheritCredentialEnvironmentOrExtraFD(t *testing.T) {
	t.Setenv("SYNTHETIC_TOKEN", "nonsecret-canary")
	t.Setenv("SSH_AUTH_SOCK", "/nonsecret-canary")
	path := t.TempDir() + "/nonsecret-canary"
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(path, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	} // Deliberately lacks CLOEXEC.
	defer func() { _ = unix.Close(fd) }()
	var s unix.Stat_t
	if err = unix.Fstat(fd, &s); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = executeUIAt(t.Context(), executable, []string{"-test.run=^TestUISubprocess$", "--", "authority", strconv.FormatUint(uint64(s.Dev), 10), strconv.FormatUint(s.Ino, 10)}, &out)
	if err != nil || !strings.Contains(out.String(), "NO_INHERITED_AUTHORITY") {
		t.Fatal("child inherited parent authority", err)
	}
}

func TestViewerEnvironmentDoesNotCarryAuthority(t *testing.T) {
	entries := []string{"PATH=/untrusted", "LANG=unexpected", "GITLAB_TOKEN=synthetic", "SSH_AUTH_SOCK=/secret", "TMUX=untrusted", "TTY_FORCE=1", "DBUS_SYSTEM_BUS_ADDRESS=unexpected", "TERM=xterm-256color", "COLORTERM=truecolor", "NO_COLOR=anything", "TERM=bad\x1b"}
	got := strings.Join(viewerEnvironment(entries), "\n")
	if got != "PATH=/usr/bin:/bin\nLANG=C.UTF-8\nTERM=xterm-256color\nCOLORTERM=truecolor\nNO_COLOR=1" {
		t.Fatalf("unexpected child environment: %q", got)
	}
}
