package main

import (
	"bytes"
	"context"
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
		return err
	}
	c, err := in.Config()
	if err != nil {
		return err
	}
	if err = validateFetchInput(in, c); err != nil {
		return err
	}
	collector, worker, finalizer, err := fetchStores(in.CollectorChannel, in.WorkerChannel, in.FinalizerChannel)
	if err != nil {
		return err
	}
	_ = finalizer.Close()
	_ = worker.Close()
	_ = collector.Close()
	executable, err := os.Executable()
	if err != nil {
		return errors.New("fetch executable unavailable")
	}
	f, err := adminfile.Open(executable)
	if err != nil {
		return errors.New("untrusted Fetch executable")
	}
	_ = f.Close()
	token, err := readSystemdCredential()
	if err != nil {
		return err
	}
	defer clear(token)
	return relayCredential(ctx, executable, args[1], token, out)
}

func relayCredential(ctx context.Context, executable, request string, token []byte, out io.Writer) error {
	reader, writer, err := os.Pipe()
	if err != nil {
		return errors.New("credential pipe unavailable")
	}
	defer func() { _ = reader.Close(); _ = writer.Close() }()
	cmd := exec.CommandContext(ctx, executable, "fetch-session-child", "--request", request, "--credential-fd", "3")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.ExtraFiles = []*os.File{reader}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 5 * time.Second
	if err = cmd.Start(); err != nil {
		return errors.New("credential-bearing role did not start")
	}
	_ = reader.Close()
	sent := make(chan error, 1)
	go func() { _, err := io.Copy(writer, bytes.NewReader(token)); _ = writer.Close(); sent <- err }()
	err = cmd.Wait()
	_ = writer.Close()
	pipeErr := <-sent
	if err != nil || pipeErr != nil {
		return errors.New("credential-bearing role failed")
	}
	return nil
}
