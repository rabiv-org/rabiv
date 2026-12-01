package correlate

import "github.com/rabiv-org/rabiv/internal/domain/artifact"

// PIDNamespace preserves native process.ns.pid. Missing is_host is the protobuf
// false default; only explicit true plus a matching nonzero inode can exclude.
// This is sensor metadata, not authenticated identity or container attribution.
type PIDNamespace struct {
	Inum   uint32 `json:"inum"`
	IsHost bool   `json:"is_host"`
}

// HostPIDNamespace binds the live /proc witness to one immutable capture. It is
// optional internal metadata; legacy evidence never receives an inferred value.
type HostPIDNamespace struct {
	Inum      uint32 `json:"inum"`
	HostID    string `json:"host_id"`
	BootID    string `json:"boot_id"`
	CaptureID string `json:"capture_id"`
}

func (n HostPIDNamespace) valid() bool {
	return n == (HostPIDNamespace{}) || n.Inum != 0 && artifact.ValidateID(n.HostID) == nil && artifact.ValidateID(n.BootID) == nil && artifact.ValidateID(n.CaptureID) == nil
}

func (n HostPIDNamespace) matches(host, boot string) bool {
	return n == (HostPIDNamespace{}) || n.HostID == host && n.BootID == boot
}

// UnattributedHostExecutions does not change correlation. Under the supported
// private-PID Docker profile it identifies only otherwise unbound host execs.
// Any container claim, process conflict or linked container identity vetoes
// exclusion. In particular, host-namespace runc stages can have Docker IDs.
func UnattributedHostExecutions(events []AttributedEvent, inum uint32) map[string]bool {
	if inum == 0 {
		return nil
	}
	processes, conflicts := processIndex(events)
	linked := map[string]bool{}
	for _, a := range events {
		e := a.Event
		if e.ContainerID != "" {
			linked[e.ExecID], linked[e.ParentExecID] = true, true
		}
		if e.Kind == ProcessExec && !hostExec(a, inum) {
			linked[e.ExecID] = true
		}
	}
	result := map[string]bool{}
	for id, index := range processes {
		a := events[index]
		if !conflicts[id] && !linked[id] && (a.Event.ParentExecID == "" || !linked[a.Event.ParentExecID]) && hostExec(a, inum) {
			result[id] = true
		}
	}
	return result
}

func hostExec(a AttributedEvent, inum uint32) bool {
	e := a.Event
	return a.Resolution == "NO_CONTAINER_ID" && e.ContainerID == "" && e.Source == "TETRAGON" && e.Kind == ProcessExec && e.NativeKind == "process_exec" && e.ExecID != "" && e.PID != 0 && e.PIDNamespace.Inum == inum && e.PIDNamespace.IsHost
}
