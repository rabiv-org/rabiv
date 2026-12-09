package tetragon

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestNativeExporterDestinationsAreLocalAndLiteral(t *testing.T) {
	for _, tc := range []struct {
		address string
		want    bool
	}{
		{"unix:///run/tetragon/tetragon.sock", true},
		{"127.0.0.1:54321", true}, {"[::1]:54321", true}, {"localhost:54321", true},
		{"unapproved.example:54321", false}, {"10.0.0.1:54321", false}, {"127.0.0.1:0", false}, {"localhost:99999", false},
		{"unix:///run/../etc/socket", false}, {"unix:///run/socket%n", false}, {"unix:///run/socket\n", false},
	} {
		if got := ValidExportAddress(tc.address); got != tc.want {
			t.Fatalf("%q: got %v", tc.address, got)
		}
	}
}

const exportWitness = `{"time":"2026-11-28T16:54:40Z","process_exec":{"process":{"exec_id":"test-exec","pid":1,"binary":"/bin/test"}}}` + "\n"

// The test executable supplies a gated, non-sensitive exporter without a script,
// telemetry endpoint or bypass of OpenExport's administrator-file checks.
func TestNativeExportProcess(t *testing.T) {
	mode := os.Args[len(os.Args)-1]
	if mode != "write-after-close" && mode != "exit-failure" && mode != "exit-success" {
		return
	}
	if _, err := io.WriteString(os.Stdout, exportWitness); err != nil {
		os.Exit(98)
	}
	gate := os.NewFile(3, "test-gate")
	var b [1]byte
	if _, err := io.ReadFull(gate, b[:]); err != nil {
		os.Exit(98)
	}
	if mode == "exit-failure" {
		os.Exit(23)
	}
	if mode == "exit-success" {
		os.Exit(0)
	}
	if _, err := io.WriteString(os.Stdout, exportWitness); err != nil {
		os.Exit(23)
	}
	os.Exit(99)
}

func testExportProcess(t *testing.T, mode string) (*Export, *os.File, func() error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	gate, release, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gate.Close(); _ = release.Close() })
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestNativeExportProcess$", "--", mode)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.ExtraFiles = []*os.File{gate}
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	reader, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = gate.Close()
	e := &Export{pipe: reader.(*os.File), cancel: cancel, done: make(chan error, 1)}
	exited := make(chan struct{})
	var exitErr error
	go func() {
		exitErr = cmd.Wait()
		e.done <- exitErr
		close(exited)
	}()
	wait := func() error {
		t.Helper()
		select {
		case <-exited:
			return exitErr
		case <-time.After(12 * time.Second):
			t.Fatal("test exporter was not reaped")
			return nil
		}
	}
	t.Cleanup(func() { cancel(); _ = reader.Close(); _ = wait() })
	return e, release, wait
}

func TestExportCaptureStreamShutdownRace(t *testing.T) {
	e, release, wait := testExportProcess(t, "write-after-close")
	stream, err := NewStream(e, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if event, err := stream.Next(); err != nil || event.ExecID != "test-exec" {
		t.Fatalf("exporter did not supply a valid observation: %+v %v", event, err)
	}
	if err = stream.Close(); err != nil {
		t.Fatal(err)
	}
	// Force the late write/exit before the entrypoint's final Close; no sleep or
	// scheduler luck is needed to reproduce the old raw-pipe shutdown ordering.
	_, _ = release.Write([]byte{1})
	var exit *exec.ExitError
	if err = wait(); !errors.As(err, &exit) {
		t.Fatalf("expected the exporter to terminate: %v", err)
	}
	t.Logf("exporter exit after stream shutdown: %v", exit)
	if err = e.Close(); err != nil {
		t.Fatalf("intentional capture-stream shutdown reported as export failure: %v", err)
	}
}

func TestExportClosePreservesIndependentExit(t *testing.T) {
	for _, mode := range []string{"exit-failure", "exit-success"} {
		t.Run(mode, func(t *testing.T) {
			e, release, wait := testExportProcess(t, mode)
			stream, err := NewStream(e, 4096)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = stream.Next(); err != nil {
				t.Fatal(err)
			}
			if _, err = release.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			exitErr := wait()
			wantFailure := mode == "exit-failure"
			if wantFailure {
				var exit *exec.ExitError
				if !errors.As(exitErr, &exit) || exit.ExitCode() != 23 {
					t.Fatalf("wrong independent failure: %v", exitErr)
				}
			} else if exitErr != nil {
				t.Fatal(exitErr)
			}
			for range 2 {
				if err = stream.Close(); errors.Is(err, ErrExport) != wantFailure {
					t.Fatalf("independent exit classification changed: %v", err)
				}
			}
		})
	}
}

func TestExportCloseStopsActiveProcess(t *testing.T) {
	e, _, wait := testExportProcess(t, "write-after-close")
	stream, err := NewStream(e, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Next(); err != nil {
		t.Fatal(err)
	}
	readDone := make(chan error, 1)
	go func() { _, err := stream.Next(); readDone <- err }()
	if err = e.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-readDone:
		if err == nil {
			t.Fatal("closed export delivered an invented observation")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("export shutdown did not unblock the stream reader")
	}
	var exit *exec.ExitError
	if err = wait(); !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("owned exporter was not killed and reaped: %v", err)
	}
	if err = e.Close(); err != nil {
		t.Fatalf("Close is not idempotent: %v", err)
	}
}
