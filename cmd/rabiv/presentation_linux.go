package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/platform/adminfile"
	"github.com/rabiv-org/rabiv/internal/platform/process"
	"golang.org/x/sys/unix"
)

const uiExecutable = "/usr/local/libexec/rabiv/rabiv-ui"

func runPresentation(ctx context.Context, args []string, out io.Writer) error {
	o, err := presentation.ParseCommand(args)
	if err != nil {
		return err
	}
	if o.Help != "" {
		_, err = io.WriteString(out, o.Help)
		return err
	}
	d, err := launcher.LoadDeployment(launcher.DefaultDeployment)
	if err != nil {
		return err
	}
	// NNP is thread-local. Keep preparation and the subsequent exec on the
	// same OS thread so the child inherits the verified restriction.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err = process.PrepareViewer(d.Principals.Operator.UID, d.Principals.Operator.GID, d.Groups.Report); err != nil {
		return presentation.ErrPermission
	}
	if err = checkUIExecutable(uiExecutable); err != nil {
		return err
	}
	return executeUI(ctx, args, out)
}

func checkUIExecutable(path string) error {
	f, err := adminfile.Open(path)
	if err != nil {
		return errors.New("presentation executable unavailable; ask the administrator to install the matching rabiv-ui")
	}
	defer func() { _ = f.Close() }()
	i, err := f.Stat()
	if err != nil {
		return err
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	if !ok || s.Gid != 0 || s.Nlink != 1 || i.Mode().Perm() != 0755 {
		return errors.New("unsafe presentation executable")
	}
	if _, err = unix.Fgetxattr(int(f.Fd()), "security.capability", nil); !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
		return errors.New("unsafe presentation executable capabilities")
	}
	return nil
}

func executeUI(ctx context.Context, args []string, out io.Writer) error {
	return executeUIAt(ctx, uiExecutable, args, out)
}

// Production passes only the checked fixed executable. The private path seam
// permits subprocess cancellation/output tests without installing lab binaries.
func executeUIAt(ctx context.Context, path string, args []string, out io.Writer) error {
	// ExtraFiles=nil does not close caller descriptors lacking CLOEXEC. Mark
	// them without closing the parent's runtime FDs; only stdio survives exec.
	if unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC) != nil {
		return errors.New("viewer descriptor isolation unavailable")
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = viewerEnvironment(os.Environ())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, out, os.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if err == nil || ctx.Err() != nil && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		return nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return presentation.ErrReported
	}
	return errors.New("presentation process failed; monitoring was not stopped")
}

func publicHelp(args []string) string {
	if len(args) < 2 {
		return ""
	}
	last := args[len(args)-1]
	if last != "--help" && last != "-h" {
		return ""
	}
	switch {
	case len(args) == 2 && args[0] == "monitor":
		return "Usage: rabiv monitor [--config /etc/rabiv/config.json]\n\nRun one bounded session using the administrator-controlled configuration.\n"
	case args[0] == "auth" && (len(args) == 2 || len(args) == 3 && (args[1] == "configure" || args[1] == "check" || args[1] == "remove")):
		return "Usage: rabiv auth configure|check|remove [--deployment /etc/rabiv/deployment.json]\n\nManage the encrypted GitLab credential through the existing root-only workflow.\n"
	case args[0] == "policy" && (len(args) == 2 || len(args) == 3 && args[1] == "validate"):
		return "Usage: rabiv policy validate --file POLICY.json\n\nValidate a bounded policy document; validation is not administrative authorization.\n"
	default:
		return ""
	}
}

func viewerEnvironment(entries []string) []string {
	result := []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	for _, entry := range entries {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		switch key {
		case "NO_COLOR":
			if value != "" {
				result = append(result, "NO_COLOR=1")
			}
		case "TERM", "COLORTERM":
			if len(value) <= 128 && strings.IndexFunc(value, func(r rune) bool {
				return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("_+.-", r)
			}) == -1 {
				result = append(result, entry)
			}
		}
	}
	return result
}
