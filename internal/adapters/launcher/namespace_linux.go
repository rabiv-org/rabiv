package launcher

import (
	"syscall"

	"github.com/rabiv-org/rabiv/internal/app/correlate"
)

// The administrator must keep the trusted launcher in the host PID namespace.
// Read its own namespace: PID 1 may be inaccessible under the unchanged profile.
// An unavailable/out-of-range witness disables exclusion, never capture itself.
func launcherPIDNamespace(stat func(string, *syscall.Stat_t) error) uint32 {
	var ns syscall.Stat_t
	if stat("/proc/self/ns/pid", &ns) != nil || ns.Ino == 0 || ns.Ino > uint64(^uint32(0)) {
		return 0
	}
	return uint32(ns.Ino)
}

func (d *Dispatcher) captureInput() CaptureInput {
	in := CaptureInput{InputHeader: d.Header(), ID: "capture-" + d.layout.ID, OutputChannel: d.layout.Capture.Path, DockerSocket: d.deployment.DockerSocket, TetraBinary: d.deployment.Binaries.Tetra, TetragonAddress: d.deployment.TetragonAddress, BootID: d.manager.bootID}
	if d.manager.hostPIDNamespace != 0 {
		in.HostPIDNamespace = correlate.HostPIDNamespace{Inum: d.manager.hostPIDNamespace, HostID: d.config.HostID, BootID: in.BootID, CaptureID: in.ID}
	}
	return in
}
