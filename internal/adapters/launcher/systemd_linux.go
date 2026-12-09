package launcher

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/monitor"
)

type roleInvocation struct {
	Operation        monitor.Operation
	InputPath        string
	Layout           Layout
	Job              JobLayout
	CredentialPath   string
	CheckpointVerify bool
	CheckpointNotice func(CheckpointNotice)
}

func (d Deployment) roleCommand(i roleInvocation) (string, []string, error) {
	if !safePath(i.InputPath) || !within(i.InputPath, i.Layout.Root) || !childName(i.Layout.ID) || i.Layout.Root != filepath.Join(d.SessionRoot, i.Layout.ID) {
		return "", nil, ErrDeployment
	}
	var executable, command string
	switch i.Operation {
	case monitor.Discover, monitor.FetchJob, monitor.AuthCheck:
		executable, command = d.Binaries.Ingestor, "fetch-session"
	case monitor.StartCapture:
		executable, command = d.Binaries.Collector, "capture-session"
	case monitor.ProcessCapture:
		executable, command = d.Binaries.Collector, "process-session"
	case monitor.EvaluateCheckpoint:
		executable, command = d.Binaries.Collector, "process-checkpoint"
		if i.CheckpointVerify {
			executable, command = d.Binaries.Verifier, "assess-checkpoint"
		}
	case monitor.Finalize:
		executable, command = d.Binaries.Ingestor, "finalize-session"
	case monitor.Assess:
		executable, command = d.Binaries.Verifier, "assess"
	default:
		return "", nil, monitor.ErrRequest
	}
	return executable, []string{command, "--request", i.InputPath}, nil
}

func (d Deployment) roleAccess(i roleInvocation) (Principal, []int, []string, error) {
	p, g, l, j := d.Principals, d.Groups, i.Layout, i.Job
	switch i.Operation {
	case monitor.Discover, monitor.FetchJob, monitor.AuthCheck:
		return p.Fetch, []int{g.FetchCollector, g.FetchWorker, g.FetchFinalizer}, []string{l.FetchCollector.Config.RootDir, j.FetchWorker.Config.RootDir, j.FetchFinalizer.Config.RootDir}, nil
	case monitor.StartCapture:
		return Principal{}, []int{g.CaptureCollector}, []string{l.Capture.Config.RootDir}, nil
	case monitor.ProcessCapture:
		return p.Collector, []int{g.FetchCollector, g.CaptureCollector, g.Evidence}, []string{l.Evidence.Config.RootDir}, nil
	case monitor.EvaluateCheckpoint:
		if i.CheckpointVerify {
			return p.Verifier, []int{g.Evidence, g.Artifact, g.Report}, []string{l.Assessment.Config.RootDir}, nil
		}
		return p.Collector, []int{g.FetchCollector, g.CaptureCollector, g.Evidence}, []string{l.Evidence.Config.RootDir}, nil
	case monitor.Finalize:
		return p.Finalizer, []int{g.FetchFinalizer, g.WorkerFinalizer, g.Artifact}, []string{l.Artifact.Config.RootDir}, nil
	case monitor.Assess:
		return p.Verifier, []int{g.Evidence, g.Artifact, g.Report}, []string{l.Assessment.Config.RootDir}, nil
	default:
		return Principal{}, nil, nil, monitor.ErrRequest
	}
}

func (d Deployment) roleProperties(i roleInvocation, timeout int) ([]string, error) {
	p, groups, writable, err := d.roleAccess(i)
	if err != nil || timeout <= 0 || timeout > 7260 {
		return nil, ErrDeployment
	}
	groupNames := make([]string, 0, len(groups))
	for _, g := range groups {
		groupNames = append(groupNames, strconv.Itoa(g))
	}
	for _, path := range writable {
		if !safePath(path) || !within(path, i.Layout.Root) && !within(path, i.Layout.ReportRoot) {
			return nil, ErrDeployment
		}
	}
	l := d.ProcessingLimits
	props := []string{
		"User=" + strconv.Itoa(p.UID), "Group=" + strconv.Itoa(p.GID), "SupplementaryGroups=" + strings.Join(groupNames, " "),
		"NoNewPrivileges=yes", "CapabilityBoundingSet=", "AmbientCapabilities=", "UMask=0077",
		"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes", "PrivateMounts=yes",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes", "ProtectClock=yes", "ProtectHostname=yes",
		"RestrictNamespaces=yes", "RestrictRealtime=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes", "ProtectProc=invisible", "SystemCallArchitectures=native",
		"ReadWritePaths=" + strings.Join(writable, " "),
		"MemoryMax=" + strconv.FormatUint(l.MemoryBytes, 10), "MemorySwapMax=0", "CPUQuota=" + strconv.Itoa(l.CPUPercent) + "%", "TasksMax=" + strconv.Itoa(l.Tasks),
		"RuntimeMaxSec=" + strconv.Itoa(timeout), "TimeoutStopSec=30s", "KillMode=control-group",
	}
	return d.roleNetworkProperties(i, props)
}

func (d Deployment) roleNetworkProperties(i roleInvocation, props []string) ([]string, error) {
	denied := []string{d.CredentialDir, d.DecisionRoot}
	switch i.Operation {
	case monitor.Discover, monitor.FetchJob, monitor.AuthCheck:
		if !safePath(i.CredentialPath) || !within(i.CredentialPath, d.CredentialDir) {
			return nil, ErrDeployment
		}
		props = append(props, "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "LoadCredentialEncrypted=gitlab-api:"+i.CredentialPath)
		// /etc/resolv.conf may point into /run/systemd/resolve on Ubuntu.
		// Mask management endpoints without hiding Fetch's required DNS data.
		denied = append(denied, "-/run/systemd/private", "-/run/systemd/io.systemd.Manager", "-/run/dbus", "-/run/user", "-"+d.DockerSocket)
		if strings.HasPrefix(d.TetragonAddress, "unix://") {
			denied = append(denied, "-"+strings.TrimPrefix(d.TetragonAddress, "unix://"))
		}
	case monitor.StartCapture:
		props = append(props, "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX")
		// Mask control sockets; hiding the runtime tree breaks namespace setup on Ubuntu systemd 255.
		denied = append(denied, "-/run/systemd/private", "-/run/systemd/io.systemd.Manager", "-/run/dbus", "-/run/user")
	default:
		props = append(props, "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX", "IPAddressDeny=any", "TemporaryFileSystem=/run:ro,nosuid,nodev,noexec,mode=0755")
	}
	return append(props, "InaccessiblePaths="+strings.Join(denied, " ")), nil
}

type commandOutput struct {
	bytes.Buffer
	limit int
}

func (b *commandOutput) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		return 0, errors.New("role output limit")
	}
	return b.Buffer.Write(p)
}

func systemctl(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.WaitDelay = time.Second
	out := &commandOutput{limit: 4096}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	err := cmd.Run()
	return out.String(), err
}

type unitIdentity struct{ load, invocation, marker string }

func readUnit(ctx context.Context, run func(context.Context, ...string) (string, error), name string) (unitIdentity, error) {
	out, err := run(ctx, "show", "--property=LoadState,InvocationID,SyslogIdentifier", "--no-pager", name)
	u := unitIdentity{}
	for line := range strings.SplitSeq(out, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "LoadState":
			u.load = v
		case "InvocationID":
			u.invocation = v
		case "SyslogIdentifier":
			u.marker = v
		}
	}
	if u.load != "not-found" && (err != nil || u.load != "loaded") {
		return u, ErrCleanup
	}
	return u, nil
}

func (u unitIdentity) validInvocation() bool {
	if len(u.invocation) != 32 || u.invocation == strings.Repeat("0", 32) {
		return false
	}
	_, err := hex.DecodeString(u.invocation)
	return err == nil
}

// stopOwned consumes only a locally registered unpredictable marker. A unit
// name/description alone is never stop authority. The host administrator controls
// unit management; systemctl has no atomic compare-and-stop operation.
func stopOwned(ctx context.Context, run func(context.Context, ...string) (string, error), name, marker string, started bool) error {
	for ctx.Err() == nil {
		u, err := readUnit(ctx, run, name)
		if err != nil {
			return ErrCleanup
		}
		if u.load == "loaded" {
			if u.marker != marker || !u.validInvocation() {
				return ErrCleanup
			}
			current, err := readUnit(ctx, run, name)
			if err != nil || current != u {
				return ErrCleanup
			}
			if _, err = run(ctx, "stop", name); err != nil {
				return ErrCleanup
			}
			return nil
		}
		if started {
			return nil
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return ErrCleanup
}
