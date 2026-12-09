// rabiv is the public observe-only monitoring entrypoint. Its private launcher
// mode is installed only as a root-owned socket-activated service.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	live "github.com/rabiv-org/rabiv/internal/adapters/presentation/live"
	reports "github.com/rabiv-org/rabiv/internal/adapters/storage/report"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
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

const usage = presentation.RootHelp

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		_, err := io.WriteString(out, usage)
		return err
	}
	if help := publicHelp(args); help != "" {
		_, err := io.WriteString(out, help)
		return err
	}
	switch args[0] {
	case "watch", "report":
		return runPresentation(ctx, args, out)
	case "policy":
		return validatePolicy(args[1:], out)
	case "monitor":
		return runMonitor(ctx, args[1:], out)
	case "auth":
		return runAuth(ctx, args[1:], out)
	case "--internal-launcher":
		return runLauncher(ctx, args[1:])
	default:
		return errors.New("unknown command; use rabiv --help")
	}
}

func flags(name string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	return f
}

func validatePolicy(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "validate" {
		return errors.New("use rabiv policy validate --file POLICY.json")
	}
	f := flags("policy validate")
	path := f.String("file", "", "bounded policy file to validate")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 || *path == "" {
		return errors.New("invalid policy arguments")
	}
	fd, err := unix.Open(*path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return errors.New("policy file unavailable")
	}
	file := os.NewFile(uintptr(fd), "policy-input")
	defer func() { _ = file.Close() }()
	i, err := file.Stat()
	if err != nil || !i.Mode().IsRegular() {
		return errors.New("policy must be a regular file")
	}
	b, err := acquire.ReadLimit(file, 1<<20)
	if err != nil {
		return errors.New("policy input exceeds limit")
	}
	p, err := policy.Decode(b)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		Valid  bool             `json:"valid"`
		Policy policy.Reference `json:"policy"`
	}{true, p.Reference()})
}

func runMonitor(ctx context.Context, args []string, out io.Writer) error {
	f := flags("monitor")
	path := f.String("config", "/etc/rabiv/config.json", "trusted configuration")
	if f.Parse(args) != nil || f.NArg() != 0 {
		return errors.New("invalid monitor arguments")
	}
	c, raw, p, d, err := loadMonitor(*path)
	if err != nil {
		return err
	}
	if process.Check(d.Principals.Controller.UID, d.Principals.Controller.GID, []int{d.Groups.Control, d.Groups.Report}) != nil {
		return process.ErrCredentials
	}
	client, err := launcher.Dial(ctx, d.SocketPath)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	store := &reports.Store{Root: d.ReportRoot, ControllerUID: d.Principals.Controller.UID, ControllerGID: d.Principals.Controller.GID, ReportGID: d.Groups.Report}
	defer func() { _ = store.Close() }()
	encoder := json.NewEncoder(out)
	engine := monitor.Engine{Config: c, ConfigDigest: acquire.Hash(raw), PolicyDigest: p.Reference().Digest, Control: client, Reports: store}
	projection := presentation.NewAccumulator(c.Limits.Defaults().MaxJobs)
	publisher := live.StartPublisher(projection, live.Config{UID: d.Principals.Controller.UID, GID: d.Principals.Controller.GID, ReportGID: d.Groups.Report}, func(code string) { _, _ = fmt.Fprintln(os.Stderr, code) })
	defer publisher.Close()
	engine.Observe = projection.Observe
	var outputErr error
	engine.Notify = func(e monitor.Event) {
		if outputErr == nil {
			outputErr = encoder.Encode(e)
		}
	}
	s, ref, err := engine.Run(ctx)
	if ref.ID != "" {
		err = errors.Join(err, encoder.Encode(struct {
			Session   string `json:"session_id"`
			Reference any    `json:"summary_ref"`
		}{s.SessionID, ref}))
	}
	result := errors.Join(err, outputErr)
	projection.Complete(s, ref, result)
	return result
}

func runLauncher(ctx context.Context, args []string) error {
	if len(args) != 0 || os.Getuid() != 0 || os.Geteuid() != 0 {
		return launcher.ErrUnauthorized
	}
	d, err := launcher.LoadDeployment(launcher.DefaultDeployment)
	if err != nil {
		return err
	}
	conn, err := net.FileConn(os.Stdin)
	if err != nil {
		return launcher.ErrUnauthorized
	}
	defer func() { _ = conn.Close() }()
	c, ok := conn.(*net.UnixConn)
	if !ok {
		return launcher.ErrUnauthorized
	}
	dispatcher, err := launcher.NewDispatcher(d)
	if err != nil {
		return err
	}
	defer func() { _ = dispatcher.Close() }()
	ctx, cancel := context.WithTimeout(ctx, dispatcher.Lifetime())
	defer cancel()
	operations, inflight := dispatcher.ControlLimits()
	err = launcher.Serve(ctx, c, d.Principals.Controller.UID, d.Principals.Controller.GID, operations, inflight, dispatcher)
	return errors.Join(err, dispatcher.Close())
}

// root auth commands and nonroot monitoring pin the same administrator profile.
func loadMonitor(path string) (monitor.Config, []byte, policy.Pinned, launcher.Deployment, error) {
	d, err := launcher.LoadDeployment(launcher.DefaultDeployment)
	if err != nil || path != d.ConfigPath {
		return monitor.Config{}, nil, policy.Pinned{}, d, launcher.ErrDeployment
	}
	c, b, p, err := d.LoadInputs()
	if err == nil && c.Deployment != launcher.DefaultDeployment {
		err = launcher.ErrDeployment
	}
	return c, b, p, d, err
}
