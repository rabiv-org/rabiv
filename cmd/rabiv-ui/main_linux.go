// rabiv-ui is an internal report-reader executable. The public rabiv dispatcher
// checks identity and restricts the process before any Charm package initializes.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/charmbracelet/colorprofile"
	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	"github.com/rabiv-org/rabiv/internal/adapters/presentation/live"
	"github.com/rabiv-org/rabiv/internal/adapters/presentation/terminal"
	"github.com/rabiv-org/rabiv/internal/adapters/storage/report"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/platform/process"
	"golang.org/x/sys/unix"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout)
	cancel()
	if err != nil {
		if !errors.Is(err, presentation.ErrReported) {
			_, _ = fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	o, err := presentation.ParseCommand(args)
	if err != nil {
		return err
	}
	if o.Help != "" {
		return writeText(out, o.Help)
	}
	d, err := launcher.LoadDeployment(launcher.DefaultDeployment)
	if err != nil {
		return err
	}
	if err = process.CheckViewer(d.Principals.Operator.UID, d.Principals.Operator.GID, d.Groups.Report); err != nil {
		return presentation.ErrPermission
	}
	b, err := report.OpenBrowser(report.BrowseConfig{Root: d.ReportRoot, ControllerUID: d.Principals.Controller.UID, ControllerGID: d.Principals.Controller.GID, VerifierUID: d.Principals.Verifier.UID, VerifierGID: d.Principals.Verifier.GID, OperatorUID: d.Principals.Operator.UID, OperatorGID: d.Principals.Operator.GID, ReportGID: d.Groups.Report})
	if err != nil {
		return err
	}
	defer func() { _ = b.Close() }()
	r, interactive, profile := displayOptions(o, out)
	if o.Command == "watch" {
		w := &presentation.Watcher{Service: live.Systemd{}, Reader: live.Reader{Config: live.Config{UID: d.Principals.Controller.UID, GID: d.Principals.Controller.GID, ReportGID: d.Groups.Report}}, Reports: b}
		return terminal.Watch(ctx, w, out, os.Stderr, r, interactive, o.Format == "json", os.Stdin, profile)
	}
	if o.Format == "styled" {
		out = &colorprofile.Writer{Forward: out, Profile: profile}
	}
	return showReport(ctx, b, o, r, out)
}

func displayOptions(o presentation.Options, out io.Writer) (terminal.Renderer, bool, colorprofile.Profile) {
	r := terminal.Renderer{Width: 80}
	stdout, ok := out.(*os.File)
	if !ok {
		return r, false, colorprofile.NoTTY
	}
	_, outputErr := unix.IoctlGetTermios(int(stdout.Fd()), unix.TCGETS)
	_, inputErr := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TCGETS)
	if size, err := unix.IoctlGetWinsize(int(stdout.Fd()), unix.TIOCGWINSZ); err == nil {
		r.Width, r.Height = int(size.Col), int(size.Row)
	}
	interactive := outputErr == nil && inputErr == nil && os.Getenv("TERM") != "" && os.Getenv("TERM") != "dumb"
	profile := colorprofile.NoTTY
	if outputErr == nil {
		profile = colorprofile.ASCII
	}
	if outputErr == nil && !o.NoColor && os.Getenv("NO_COLOR") == "" {
		profile = colorprofile.Env(os.Environ())
		r.Color = profile > colorprofile.ASCII
	}
	return r, interactive, profile
}

type reportReader interface {
	presentation.SummaryReader
	List(context.Context, int) (presentation.History, error)
	Job(context.Context, presentation.SummaryRecord, string) (presentation.JobRecord, error)
}

func showReport(ctx context.Context, b reportReader, o presentation.Options, r terminal.Renderer, out io.Writer) error {
	if o.Command == "list" {
		h, err := b.List(ctx, o.Limit)
		if err != nil {
			return err
		}
		if o.Format == "json" {
			return json.NewEncoder(out).Encode(h)
		}
		return writeText(out, r.History(h))
	}
	s, err := b.Summary(ctx, o.Session, nil)
	if err != nil {
		return err
	}
	if o.Job != "" {
		j, err := b.Job(ctx, s, o.Job)
		if err != nil {
			return err
		}
		if o.Format == "json" {
			_, err = io.Copy(out, bytes.NewReader(j.Bytes))
		} else {
			err = writeText(out, r.Job(j.Value))
		}
		return err
	}
	if o.Format == "json" {
		_, err = io.Copy(out, bytes.NewReader(s.Bytes))
	} else {
		err = writeText(out, r.Summary(s.Value))
	}
	return err
}

func writeText(out io.Writer, value string) error {
	_, err := io.Copy(out, strings.NewReader(value))
	return err
}
