package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	"github.com/rabiv-org/rabiv/internal/platform/adminfile"
)

// This entrypoint runs inside the Fetch unit, after PID 1 loaded its encrypted
// credential. The pipe belongs to a real child, not the systemd-run client.
func runFetchBootstrap(ctx context.Context, args []string, out io.Writer) error {
	var in launcher.FetchInput
	if err := launcher.ReadRoleInput(args, &in); err != nil {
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
	_ = finalizer.Close()
	_ = worker.Close()
	_ = collector.Close()
	executable, err := os.Executable()
	if err != nil {
		return fetchFailure(out, "FETCH_EXECUTABLE_INVALID", err)
	}
	f, err := adminfile.Open(executable)
	if err != nil {
		return fetchFailure(out, "FETCH_EXECUTABLE_INVALID", err)
	}
	_ = f.Close()
	token, err := readSystemdCredential()
	if err != nil {
		return fetchFailure(out, "FETCH_CREDENTIAL_LOAD_FAILED", err)
	}
	defer clear(token)
	return relayCredential(ctx, executable, args[1], token, out)
}

func relayCredential(ctx context.Context, executable, request string, token []byte, out io.Writer) error {
	reader, writer, err := os.Pipe()
	if err != nil {
		return fetchFailure(out, "FETCH_CREDENTIAL_PIPE_FAILED", err)
	}
	defer func() { _ = reader.Close(); _ = writer.Close() }()
	cmd := exec.CommandContext(ctx, executable, "fetch-session-child", "--request", request, "--credential-fd", "3")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.ExtraFiles = []*os.File{reader}
	output := &fetchChildOutput{writer: out}
	cmd.Stdout = output
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 5 * time.Second
	if err = cmd.Start(); err != nil {
		return fetchFailure(out, "FETCH_CHILD_START_FAILED", err)
	}
	_ = reader.Close()
	sent := make(chan error, 1)
	go func() { _, err := io.Copy(writer, bytes.NewReader(token)); _ = writer.Close(); sent <- err }()
	err = cmd.Wait()
	_ = writer.Close()
	pipeErr := <-sent
	if err != nil || pipeErr != nil {
		cause := errors.Join(err, pipeErr, ctx.Err())
		if !output.wrote {
			return fetchFailure(out, "FETCH_CHILD_FAILED", cause)
		}
		return fetchSetupError{code: "FETCH_CHILD_FAILED", cause: cause}
	}
	return nil
}

// Preserve one child ACK verbatim, including partial/malformed output. Appending
// a fallback after any bytes would hide an incomplete terminal acknowledgement.
type fetchChildOutput struct {
	writer io.Writer
	wrote  bool
}

func (w *fetchChildOutput) Write(b []byte) (int, error) {
	n, err := w.writer.Write(b)
	w.wrote = w.wrote || n > 0
	return n, err
}

// Only fixed stage codes cross the role boundary. Keep the underlying cause for
// errors.Is/As without including paths, credential values or child stderr in the
// diagnostic message.
type fetchSetupError struct {
	code  string
	cause error
}

func (e fetchSetupError) Error() string { return "fetch setup failed: " + e.code }
func (e fetchSetupError) Unwrap() error { return e.cause }

func fetchFailure(out io.Writer, code string, cause error) error {
	return errors.Join(fetchSetupError{code: code, cause: cause}, json.NewEncoder(out).Encode(launcher.FetchACK{Code: code}))
}
