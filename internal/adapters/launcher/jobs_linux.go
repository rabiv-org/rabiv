package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/rabiv-org/rabiv/internal/adapters/worker"
	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

func (d *Dispatcher) jobOperation(ctx context.Context, q monitor.Request) monitor.Reply {
	d.mu.Lock()
	j := d.jobs[q.Job]
	if !d.opened || d.finished || d.fatal || j == nil || j.busy || d.processingBusy || d.checkpointBusy || d.jobsBusy >= d.config.MaxInflight {
		d.mu.Unlock()
		return fail("UNKNOWN_OR_BUSY_JOB")
	}
	j.busy = true
	d.jobsBusy++
	snapshot := *j
	snapshot.codes = slices.Clone(j.codes)
	d.mu.Unlock()
	defer func() { d.mu.Lock(); j.busy = false; d.jobsBusy--; d.mu.Unlock() }()
	switch q.Operation {
	case monitor.FetchJob:
		return d.fetch(ctx, j, snapshot)
	case monitor.ProcessArtifacts:
		return d.processArtifacts(ctx, j, snapshot)
	case monitor.Finalize:
		return d.finalize(ctx, j, snapshot)
	case monitor.Assess:
		return d.assess(ctx, j, snapshot)
	default:
		return fail("INVALID_REQUEST")
	}
}

func (d *Dispatcher) fetch(ctx context.Context, j *jobState, s jobState) monitor.Reply {
	if s.fetched != nil {
		return monitor.Reply{State: "COMPLETED"}
	}
	if s.binding != "MATCHED" {
		return fail("UNRESOLVED_RUNNER")
	}
	if !s.info.Terminal() {
		return fail("JOB_NOT_TERMINAL")
	}
	credential, err := d.credential("")
	if err != nil {
		d.mu.Lock()
		j.note("FETCH_FAILED")
		d.mu.Unlock()
		return fail("CREDENTIAL_UNAVAILABLE")
	}
	id := "fetch-" + s.handle
	in := d.fetchInput(monitor.FetchJob, id, &s.info, s.layout)
	b, runErr := d.invoke(ctx, roleInvocation{Operation: monitor.FetchJob, Job: s.layout, CredentialPath: credential}, in, nil)
	var ack FetchACK
	if jsoninput.Decode(b, &ack, true) != nil || !validFetchACK(ack, id) {
		d.mu.Lock()
		j.note("FETCH_FAILED")
		d.mu.Unlock()
		return fail("INVALID_ACK")
	}
	d.mu.Lock()
	j.fetched = &ack
	if runErr != nil || ack.State == "FAILED" || ack.Code != "" {
		j.note("FETCH_FAILED")
	}
	d.mu.Unlock()
	r := monitor.Reply{State: "COMPLETED"}
	if runErr != nil || ack.Code != "" {
		r.State, r.Code = "PARTIAL", nonempty(ack.Code, "FETCH_FAILED")
	}
	return r
}

func validFetchACK(ack FetchACK, id string) bool {
	if ack.State != "FINALIZED" && ack.State != "FAILED" || ack.Refs == nil {
		return false
	}
	refs := ack.Refs
	for _, ref := range []artifact.ObjectReference{refs.Collector, refs.Worker, refs.Finalizer} {
		if ref != (artifact.ObjectReference{}) && (ref.Validate() != nil || ref.ID != id) {
			return false
		}
	}
	if refs.Collector == (artifact.ObjectReference{}) {
		return false
	}
	return refs.Worker == (artifact.ObjectReference{}) || refs.Finalizer == (artifact.ObjectReference{}) || refs.Worker == refs.Finalizer
}

func (d *Dispatcher) processArtifacts(ctx context.Context, j *jobState, s jobState) monitor.Reply {
	selection := d.config.SelectionFor(s.info.Name)
	if selection == nil || s.fetched != nil && s.fetched.State == "FAILED" {
		return monitor.Reply{State: "COMPLETED", Code: "NOT_APPLICABLE"}
	}
	if s.worker != nil {
		return monitor.Reply{State: "COMPLETED", Reference: s.worker}
	}
	if !s.staticFetchReady() {
		return fail("FETCH_FAILED")
	}
	select {
	case d.worker <- struct{}{}:
	case <-ctx.Done():
		return fail("CANCELED")
	}
	defer func() { <-d.worker }()
	encoded, err := json.Marshal(selection)
	if err != nil {
		return fail("INVALID_REQUEST")
	}
	id := "worker-" + s.handle
	ref := s.fetched.Refs.Worker
	args := []string{"--fetch-channel", s.layout.FetchWorker.Path, "--output-channel", s.layout.WorkerResult.Path, "--job-ref", ref.ID + "@" + ref.Digest.Value, "--id", id, "--selection-json", string(encoded)}
	b, runErr := worker.Launch(ctx, s.layout.WorkerProfile, args)
	if errors.Is(runErr, worker.ErrCleanupUncertain) {
		d.mu.Lock()
		d.fatal = true
		d.mu.Unlock()
	}
	var result artifact.ObjectReference
	if runErr != nil || jsoninput.Decode(b, &result, true) != nil || result.Validate() != nil || result.ID != id {
		d.mu.Lock()
		j.note("WORKER_FAILED")
		d.mu.Unlock()
		return fail("WORKER_FAILED")
	}
	d.mu.Lock()
	j.worker = &result
	d.mu.Unlock()
	return monitor.Reply{State: "COMPLETED", Reference: &result}
}

func (s jobState) staticFetchReady() bool {
	return s.fetched != nil && s.fetched.Refs != nil && s.fetched.Refs.Worker != (artifact.ObjectReference{}) && s.fetched.Refs.Finalizer != (artifact.ObjectReference{})
}

func (d *Dispatcher) finalize(ctx context.Context, j *jobState, s jobState) monitor.Reply {
	selection := d.config.SelectionFor(s.info.Name)
	if selection == nil {
		return monitor.Reply{State: "COMPLETED", Code: "NOT_APPLICABLE"}
	}
	if s.final != nil {
		return monitor.Reply{State: "COMPLETED", Reference: &s.final.Manifest}
	}
	if s.fetched == nil || s.fetched.Refs == nil || s.fetched.Refs.Finalizer == (artifact.ObjectReference{}) || s.fetched.State == "FINALIZED" && s.worker == nil {
		d.mu.Lock()
		j.note("FINALIZER_FAILED")
		d.mu.Unlock()
		return fail("FINALIZER_FAILED")
	}
	in := FinalizationInput{InputHeader: d.Header(), Job: s.info, ID: "artifact-" + s.handle, WorkflowID: "workflow-" + s.handle, GroupID: "subjects-" + s.handle, FetchChannel: s.layout.FetchFinalizer.Path, WorkerChannel: s.layout.WorkerResult.Path, OutputChannel: d.layout.Artifact.Path, JobRef: s.fetched.Refs.Finalizer, WorkerRef: s.worker, Selection: *selection}
	b, runErr := d.invoke(ctx, roleInvocation{Operation: monitor.Finalize, Job: s.layout}, in, nil)
	var refs struct {
		Manifest artifact.ObjectReference `json:"manifest"`
		Index    artifact.ObjectReference `json:"index"`
	}
	if runErr != nil || jsoninput.Decode(b, &refs, true) != nil || refs.Manifest.Validate() != nil || refs.Index.Validate() != nil || refs.Manifest.ID != in.ID || refs.Index.ID != in.ID+".index" {
		d.mu.Lock()
		j.note("FINALIZER_FAILED")
		d.mu.Unlock()
		return fail("FINALIZER_FAILED")
	}
	d.mu.Lock()
	j.final = &ingest.Finalization{Manifest: refs.Manifest, Index: refs.Index}
	d.mu.Unlock()
	return monitor.Reply{State: "COMPLETED", Reference: &refs.Manifest}
}

func (d *Dispatcher) assessmentInput(s jobState) AssessmentInput {
	selected := d.config.SelectionFor(s.info.Name)
	q := verify.Request{SessionID: d.layout.ID, AssessmentID: "assessment-" + s.handle, WorkflowID: "workflow-" + s.handle, Build: s.info.Build, HostID: d.config.HostID, BootID: d.manager.bootID, Roles: d.config.RuntimeRoles, Sensors: d.deployment.Sensors, EvidenceRef: s.evidence, StaticApplicable: selected != nil, RecordedAt: time.Now().UTC()}
	d.mu.Lock()
	q.CheckpointPrefixes = slices.Clone(d.checkpointPrefixes)
	for _, a := range d.checkpointAlerts {
		if a.Build == s.info.Build.Identity {
			q.CheckpointAlerts = append(q.CheckpointAlerts, a)
		}
	}
	d.mu.Unlock()
	if s.info.StartedAt != nil && s.info.FinishedAt != nil {
		q.JobWindow = &evidence.ObservationWindow{From: *s.info.StartedAt, Until: *s.info.FinishedAt}
	}
	if selected != nil {
		q.GroupID, q.Selection = "subjects-"+s.handle, selected
		if s.fetched != nil && s.fetched.Refs != nil && s.fetched.Refs.Finalizer != (artifact.ObjectReference{}) {
			ref := s.fetched.Refs.Finalizer
			q.JobRef = &ref
		}
		if s.final != nil {
			q.ArtifactRef, q.IndexRef = &s.final.Manifest, &s.final.Index
		}
	}
	return AssessmentInput{InputHeader: d.Header(), Job: s.info, Request: q, PolicyPath: d.layout.PolicyPath, PolicyDigest: d.pinned.Reference().Digest, RuntimeChannel: d.layout.Evidence.Path, StaticChannel: d.layout.Artifact.Path, ReportChannel: d.layout.Assessment.Path, OperationCodes: append([]string{}, s.codes...)}
}

func (d *Dispatcher) assess(ctx context.Context, j *jobState, s jobState) monitor.Reply {
	if s.report != nil {
		return monitor.Reply{State: "COMPLETED", Reference: s.report}
	}
	in := d.assessmentInput(s)
	b, runErr := d.invoke(ctx, roleInvocation{Operation: monitor.Assess, Job: s.layout}, in, nil)
	var ref artifact.ObjectReference
	if runErr != nil || jsoninput.Decode(b, &ref, true) != nil || ref.Validate() != nil || ref.ID != in.Request.AssessmentID {
		return fail("ASSESSMENT_FAILED")
	}
	d.mu.Lock()
	j.report = &ref
	d.mu.Unlock()
	return monitor.Reply{State: "COMPLETED", Reference: &ref}
}
