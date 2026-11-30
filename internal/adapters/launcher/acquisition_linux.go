package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/platform/adminfile"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

var ErrResource = errors.New("session resource envelope exhausted")

func (d *Dispatcher) credential(candidate string) (string, error) {
	name := "gitlab-api.cred"
	if candidate != "" {
		if !childName(candidate) || !strings.HasPrefix(candidate, "candidate-") {
			return "", monitor.ErrRequest
		}
		name = candidate
	}
	path := filepath.Join(d.deployment.CredentialDir, name)
	f, err := adminfile.Open(path)
	if err != nil {
		return "", ErrDeployment
	}
	defer func() { _ = f.Close() }()
	i, err := f.Stat()
	if err != nil || i.Mode().Perm() != 0600 || i.Size() <= 0 || i.Size() > 16<<10 {
		return "", ErrDeployment
	}
	return path, nil
}

func (d *Dispatcher) fetchInput(op monitor.Operation, id string, j *acquire.DiscoveredJob, layout JobLayout) FetchInput {
	return FetchInput{InputHeader: d.Header(), Operation: op, ID: id, Job: j, CollectorChannel: d.layout.FetchCollector.Path, WorkerChannel: layout.FetchWorker.Path, FinalizerChannel: layout.FetchFinalizer.Path}
}

func (d *Dispatcher) auth(ctx context.Context, q monitor.Request) monitor.Reply {
	d.mu.Lock()
	if d.opened || d.authUsed || d.finished {
		d.mu.Unlock()
		return fail("BUSY")
	}
	d.authUsed = true
	credential, err := d.credential(q.Candidate)
	if err != nil {
		d.mu.Unlock()
		return fail("CREDENTIAL_UNAVAILABLE")
	}
	if err := d.initialize(); err != nil {
		d.mu.Unlock()
		return fail("SETUP_FAILED")
	}
	d.authBusy = true
	d.mu.Unlock()
	defer func() { d.mu.Lock(); d.authBusy = false; d.mu.Unlock() }()
	input := d.fetchInput(monitor.AuthCheck, opaque("auth"), nil, d.bootstrap)
	b, runErr := d.invoke(ctx, roleInvocation{Operation: monitor.AuthCheck, Job: d.bootstrap, CredentialPath: credential}, input, nil)
	var ack FetchACK
	if jsoninput.Decode(b, &ack, true) != nil {
		return fail("INVALID_ACK")
	}
	if runErr == nil && ack.Code == "" && !validAuthACK(ack) {
		return fail("INVALID_ACK")
	}
	r := monitor.Reply{State: "COMPLETED", ArtifactAccess: ack.ArtifactAccess, Code: ack.Code}
	if runErr != nil || ack.Code != "" {
		r.State = "FAILED"
	}
	d.mu.Lock()
	d.authBusy = false
	d.mu.Unlock()
	if d.Close() != nil {
		return fail("CLEANUP_UNCONFIRMED")
	}
	return r
}

func validAuthACK(ack FetchACK) bool {
	return ack.Page == nil && ack.Refs == nil && ack.Job == nil && ack.State == "" && slices.Contains([]string{"VERIFIED", "UNVERIFIED", "UNAVAILABLE"}, ack.ArtifactAccess)
}

func (d *Dispatcher) discover(ctx context.Context, page int) monitor.Reply {
	d.mu.Lock()
	if !d.opened || d.finished || d.fatal || d.discoverBusy {
		d.mu.Unlock()
		return fail("BUSY")
	}
	d.discoverBusy = true
	d.mu.Unlock()
	defer func() { d.mu.Lock(); d.discoverBusy = false; d.mu.Unlock() }()
	credential, err := d.credential("")
	if err != nil {
		return fail("CREDENTIAL_UNAVAILABLE")
	}
	input := d.fetchInput(monitor.Discover, opaque("poll"), nil, d.bootstrap)
	input.Page = page
	b, runErr := d.invoke(ctx, roleInvocation{Operation: monitor.Discover, Job: d.bootstrap, CredentialPath: credential}, input, nil)
	var ack FetchACK
	if jsoninput.Decode(b, &ack, true) != nil {
		return fail("INVALID_ACK")
	}
	if runErr != nil || ack.Code != "" {
		r := fail(nonempty(ack.Code, "DISCOVERY_FAILED"))
		r.RetrySeconds = min(max(ack.RetrySeconds, 0), 60)
		return r
	}
	return d.registerPage(ack, page)
}

func (d *Dispatcher) registerPage(ack FetchACK, page int) monitor.Reply {
	if ack.Page == nil || len(ack.Page.Jobs) > acquire.DiscoveryPageSize || ack.Page.NextPage != 0 && (ack.Page.NextPage <= page || ack.Page.NextPage > 1000) {
		return fail("INVALID_ACK")
	}
	r := monitor.Reply{State: "COMPLETED", NextPage: ack.Page.NextPage, Jobs: []monitor.RegisteredJob{}}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, j := range ack.Page.Jobs {
		registered, err := d.register(j)
		if err != nil {
			if !errors.Is(err, ErrResource) {
				d.fatal = true
				return fail("SETUP_OR_BINDING_FAILED")
			}
			r.State, r.Code = "PARTIAL", "RESOURCE_EXHAUSTED"
			registered.Binding = "RESOURCE_EXHAUSTED"
			r.Jobs = append(r.Jobs, registered)
			continue
		}
		r.Jobs = append(r.Jobs, registered)
	}
	return r
}

func nonempty(code, fallback string) string {
	if code != "" {
		return code
	}
	return fallback
}

func (d *Dispatcher) register(info acquire.DiscoveredJob) (monitor.RegisteredJob, error) {
	r := monitor.RegisteredJob{Metadata: info, Binding: "MATCHED"}
	if info.Validate() != nil || info.Build.Identity.Instance != d.config.GitLab.Instance || info.Build.Identity.ProjectID != d.config.GitLab.ProjectID {
		return r, monitor.ErrRequest
	}
	if handle := d.identities[info.Build.Identity]; handle != "" {
		return d.refreshRegistered(handle, info)
	}
	if info.FinishedAt != nil && info.FinishedAt.Before(d.start) {
		r.Binding = "EXCLUDED_WINDOW"
		return r, nil
	}
	r.Binding = runnerBinding(info, d.config)
	if r.Binding == "EXCLUDED_RUNNER" {
		return r, nil
	}
	admission, err := d.admit(info)
	if err != nil {
		return r, err
	}
	var ns syscall.Stat_t
	if syscall.Stat("/proc/self/ns/net", &ns) != nil {
		return r, ErrDeployment
	}
	l, err := d.deployment.CreateJob(d.layout, ns.Ino)
	if err != nil {
		return r, err
	}
	j := &jobState{handle: l.ID, info: info, binding: r.Binding, layout: l, codes: []string{}}
	if r.Binding != "MATCHED" {
		j.note("UNRESOLVED_RUNNER")
	}
	d.jobs[l.ID] = j
	d.checkpointJobRevision++
	d.identities[info.Build.Identity] = l.ID
	d.contextBudget, d.reserved = admission.targets, d.reserved+admission.storage
	d.batchBytes = admission.batchBytes
	if d.captureFailed {
		j.note("RUNTIME_FAILED")
	}
	r.Handle = l.ID
	return r, nil
}

func (d *Dispatcher) refreshRegistered(handle string, info acquire.DiscoveredJob) (monitor.RegisteredJob, error) {
	j := d.jobs[handle]
	if j.info.Build.Consistent(info.Build) {
		next := d.contextBudget
		if next.Replace(j.info.Build, info.Build) != nil {
			return monitor.RegisteredJob{Metadata: info}, ErrResource
		}
		d.contextBudget = next
	}
	previous, binding := j.info, j.binding
	j.refresh(info, d.config)
	if binding != j.binding || !reflect.DeepEqual(previous, j.info) {
		d.checkpointJobRevision++
	}
	return monitor.RegisteredJob{Handle: handle, Metadata: j.info, Binding: j.binding}, nil
}

func runnerBinding(j acquire.DiscoveredJob, c monitor.Config) string {
	if j.RunnerID == "" || j.RunnerSystemID == "" {
		return "UNRESOLVED_RUNNER"
	}
	if j.RunnerID != c.GitLab.RunnerID || j.RunnerSystemID != c.GitLab.RunnerSystemID {
		return "EXCLUDED_RUNNER"
	}
	return "MATCHED"
}

type jobAdmission struct {
	targets    correlate.TargetBudget
	storage    int64
	batchBytes int
}

func (d *Dispatcher) admit(info acquire.DiscoveredJob) (jobAdmission, error) {
	var zero jobAdmission
	next := d.contextBudget
	if len(d.jobs) >= d.config.Limits.MaxJobs || next.Add(info.Build) != nil {
		return zero, ErrResource
	}
	// Reserve one worst-case ACK row on admission; no repeated whole-batch
	// serialization. 80-byte opaque IDs and a 64-byte failure code exceed the
	// fixed producer widths. 4 KiB covers the enclosing object/newline.
	row := collect.ProducedEvidence{Build: info.Build.Identity, Reference: &artifact.ObjectReference{ID: strings.Repeat("x", 80), Digest: acquire.Hash(nil)}, Code: strings.Repeat("x", 64)}
	encoded, err := json.Marshal(row)
	if err != nil || len(encoded)+1 > monitor.MaxReplyBytes-4096-d.batchBytes {
		return zero, ErrResource
	}
	reservation := int64(0)
	if d.config.SelectionFor(info.Name) != nil {
		reservation = 2*((128*(16+8+16+1)+8)<<20) + (96 << 20)
	}
	if reservation > d.config.Limits.MaxStoreBytes-d.reserved {
		return zero, ErrResource
	}
	return jobAdmission{targets: next, storage: reservation, batchBytes: d.batchBytes + len(encoded) + 1}, nil
}

func (j *jobState) refresh(info acquire.DiscoveredJob, c monitor.Config) {
	if !j.info.Build.Consistent(info.Build) {
		j.binding = "UNRESOLVED_RUNNER"
		j.note("FETCH_FAILED")
		return
	}
	newBinding := runnerBinding(info, c)
	if j.binding != "MATCHED" && newBinding == "MATCHED" {
		for i, code := range j.codes {
			if code == "UNRESOLVED_RUNNER" {
				j.codes = append(j.codes[:i], j.codes[i+1:]...)
				break
			}
		}
		j.note("RUNNER_BINDING_RESOLVED")
	}
	j.info = info
	j.binding = newBinding
	if j.binding != "MATCHED" {
		j.note("UNRESOLVED_RUNNER")
	}
}

func (j *jobState) note(code string) {
	for _, existing := range j.codes {
		if existing == code {
			return
		}
	}
	if len(j.codes) < 16 {
		j.codes = append(j.codes, code)
	}
}

func (d *Dispatcher) capture(ctx context.Context, notify func(monitor.Reply)) monitor.Reply {
	d.mu.Lock()
	if !d.opened || d.finished || d.fatal || d.captureStarted {
		d.mu.Unlock()
		return fail("ALREADY_STARTED")
	}
	d.captureStarted, d.captureBusy = true, true
	d.mu.Unlock()
	defer func() { d.mu.Lock(); d.captureBusy = false; d.mu.Unlock() }()
	id := "capture-" + d.layout.ID
	in := CaptureInput{InputHeader: d.Header(), ID: id, OutputChannel: d.layout.Capture.Path, DockerSocket: d.deployment.DockerSocket, TetraBinary: d.deployment.Binaries.Tetra, TetragonAddress: d.deployment.TetragonAddress, BootID: d.manager.bootID}
	b, runErr := d.invoke(ctx, roleInvocation{Operation: monitor.StartCapture, CheckpointNotice: func(n CheckpointNotice) { d.checkpoints.register(d.layout.ID, n) }}, in, notify)
	var ref artifact.ObjectReference
	if jsoninput.Decode(b, &ref, true) != nil || ref.Validate() != nil || ref.ID != id {
		d.mu.Lock()
		d.captureFailed = true
		d.noteRuntimeFailure()
		d.mu.Unlock()
		return fail("RUNTIME_FAILED")
	}
	d.mu.Lock()
	d.captureRef = &ref
	d.mu.Unlock()
	r := monitor.Reply{State: "COMPLETED", Reference: &ref}
	_, stats, invalid := d.checkpoints.snapshot()
	if invalid {
		stats.Failed++
		r.Code = "CHECKPOINT_DESCRIPTOR_INVALID"
	}
	r.Checkpoints = &stats
	if runErr != nil {
		d.mu.Lock()
		d.captureFailed = true
		d.noteRuntimeFailure()
		d.mu.Unlock()
		r.State, r.Code = "PARTIAL", "RUNTIME_FAILED"
	}
	return r
}
