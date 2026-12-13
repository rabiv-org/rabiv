package live

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

const MonitorUnit = "rabiv-monitor.service"

type Systemd struct{}

type limitedOutput struct{ data []byte }

func (b *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > (64<<10)-len(b.data) {
		return 0, presentation.ErrInvalid
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

func readFixed(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, presentation.ErrUnavailable
	}
	defer func() { _ = f.Close() }()
	return acquire.ReadLimit(f, limit)
}

func (Systemd) Query(ctx context.Context) (presentation.ServiceState, error) {
	var state presentation.ServiceState
	boot, err := readFixed("/proc/sys/kernel/random/boot_id", 128)
	if err != nil {
		return state, presentation.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password", "show", MonitorUnit, "--property=Id,LoadState,ActiveState,SubState,InvocationID,MainPID,ControlGroup")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	var output limitedOutput
	cmd.Stdout, cmd.Stderr = &output, io.Discard
	err = cmd.Run()
	state, parseErr := parseUnit(string(output.data), strings.TrimSpace(string(boot)))
	if parseErr != nil || err != nil && state.LoadState != "not-found" {
		return state, presentation.ErrUnavailable
	}
	return state, nil
}

func parseUnit(raw, boot string) (presentation.ServiceState, error) {
	s := presentation.ServiceState{BootID: boot}
	fields := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			if _, exists := fields[k]; exists {
				return s, presentation.ErrInvalid
			}
			fields[k] = v
		}
	}
	if fields["Id"] != MonitorUnit || artifact.ValidateID(boot) != nil {
		return s, presentation.ErrInvalid
	}
	s.LoadState, s.ActiveState, s.SubState = fields["LoadState"], fields["ActiveState"], fields["SubState"]
	s.InvocationID, s.ControlGroup = fields["InvocationID"], fields["ControlGroup"]
	pid, err := strconv.Atoi(fields["MainPID"])
	if err != nil || pid < 0 || len(s.ControlGroup) > 4096 || s.InvocationID != "" && !presentation.ValidInvocation(s.InvocationID) {
		return s, presentation.ErrInvalid
	}
	s.MainPID = pid
	return s, nil
}

func ownedInvocation(ctx context.Context) (presentation.Identity, error) {
	s, err := (Systemd{}).Query(ctx)
	if err != nil || !s.Running() || s.MainPID != os.Getpid() {
		return presentation.Identity{}, presentation.ErrUnavailable
	}
	b, err := readFixed("/proc/self/cgroup", 4096)
	if err != nil {
		return presentation.Identity{}, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if path, ok := strings.CutPrefix(line, "0::"); ok && path == s.ControlGroup && path != "" {
			return presentation.Identity{InvocationID: s.InvocationID, BootID: s.BootID}, nil
		}
	}
	return presentation.Identity{}, errors.New("presentation publisher is not the monitor service main process")
}
