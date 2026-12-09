package launcher

import (
	"context"

	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

func (d *Dispatcher) processCapture(ctx context.Context) monitor.Reply {
	d.mu.Lock()
	if !d.opened || d.finished || d.fatal || d.busyLocked() {
		d.mu.Unlock()
		return fail("BUSY")
	}
	if d.processed {
		d.mu.Unlock()
		return monitor.Reply{State: "COMPLETED"}
	}
	d.processingBusy = true
	if d.captureRef == nil {
		d.noteRuntimeFailure()
		d.processed = true
		d.processingBusy = false
		d.mu.Unlock()
		return fail("RUNTIME_FAILED")
	}
	in := CollectInput{InputHeader: d.Header(), BootID: d.manager.bootID, ID: "runtime-" + d.layout.ID, CaptureChannel: d.layout.Capture.Path, MetadataChannel: d.layout.FetchCollector.Path, OutputChannel: d.layout.Evidence.Path, CaptureRef: *d.captureRef, Targets: []MetadataTarget{}}
	expected := map[build.Identity]*jobState{}
	for _, j := range d.jobs {
		if j.fetched == nil || j.fetched.Refs == nil || j.fetched.Refs.Collector == (artifact.ObjectReference{}) {
			j.note("RUNTIME_FAILED")
			continue
		}
		in.Targets = append(in.Targets, MetadataTarget{Reference: j.fetched.Refs.Collector, Build: j.info.Build.Identity, WorkflowID: "workflow-" + j.handle, ManifestID: "evidence-" + j.handle})
		expected[j.info.Build.Identity] = j
	}
	d.mu.Unlock()
	defer func() { d.mu.Lock(); d.processingBusy = false; d.processed = true; d.mu.Unlock() }()
	if len(in.Targets) == 0 {
		return fail("RUNTIME_FAILED")
	}
	b, runErr := d.invoke(ctx, roleInvocation{Operation: monitor.ProcessCapture}, in, nil)
	var ack BatchACK
	if jsoninput.Decode(b, &ack, true) != nil || len(ack.Results) != len(expected) {
		d.mu.Lock()
		d.noteRuntimeFailure()
		d.mu.Unlock()
		return fail("INVALID_ACK")
	}
	return d.acceptBatch(ack, expected, runErr)
}

func (d *Dispatcher) acceptBatch(ack BatchACK, expected map[build.Identity]*jobState, runErr error) monitor.Reply {
	d.mu.Lock()
	defer d.mu.Unlock()
	seen := map[build.Identity]bool{}
	for _, out := range ack.Results {
		j := expected[out.Build]
		if j == nil || seen[out.Build] {
			d.noteRuntimeFailure()
			return fail("INVALID_ACK")
		}
		seen[out.Build] = true
		if out.Reference != nil {
			if out.Reference.Validate() != nil || out.Reference.ID != "evidence-"+j.handle {
				d.noteRuntimeFailure()
				return fail("INVALID_ACK")
			}
		}
	}
	// Admit the batch only after every binding has passed. A later invalid row
	// must not leave an earlier reference usable by an assessment.
	for _, out := range ack.Results {
		j := expected[out.Build]
		if out.Reference != nil {
			j.evidence = out.Reference
		} else {
			j.note("RUNTIME_FAILED")
		}
	}
	if runErr != nil {
		return monitor.Reply{State: "PARTIAL", Code: "RUNTIME_FAILED"}
	}
	return monitor.Reply{State: "COMPLETED"}
}

func (d *Dispatcher) noteRuntimeFailure() {
	for _, j := range d.jobs {
		j.note("RUNTIME_FAILED")
	}
}
