package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/collect"
	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
)

var errRoleInputLimit = errors.New("private role metadata limit")

// Dispatcher holds authorization handles and ownership state for one connection.
// It does not persist resumable jobs or evaluate evidence as root.
type Dispatcher struct {
	mu                          sync.Mutex
	deployment                  Deployment
	config                      monitor.Config
	configBytes                 []byte
	pinned                      policy.Pinned
	manager                     roleManager
	layout                      Layout
	bootstrap                   JobLayout
	state                       *State
	start                       time.Time
	jobs                        map[string]*jobState
	identities                  map[build.Identity]string
	contextBudget               correlate.TargetBudget
	batchBytes                  int
	reserved                    int64
	opened                      bool
	finished                    bool
	fatal                       bool
	authUsed                    bool
	authBusy                    bool
	captureStarted              bool
	captureBusy                 bool
	captureFailed               bool
	processingBusy              bool
	processed                   bool
	discoverBusy                bool
	jobsBusy                    int
	captureRef                  *artifact.ObjectReference
	worker                      chan struct{}
	checkpoints                 checkpointMailbox
	checkpointBusy              bool
	checkpointEvaluated         int
	checkpointJobRevision       uint64
	checkpointEvaluatedRevision uint64
	checkpointAttempts          int
	checkpointAlerts            []verify.RuntimeAlert
	checkpointPrefixes          []verify.RuntimePrefix
}

type jobState struct {
	handle                   string
	info                     acquire.DiscoveredJob
	binding                  string
	layout                   JobLayout
	fetched                  *FetchACK
	worker, evidence, report *artifact.ObjectReference
	final                    *ingest.Finalization
	busy                     bool
	codes                    []string
}

func NewDispatcher(d Deployment) (*Dispatcher, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || d.Validate() != nil {
		return nil, ErrUnauthorized
	}
	if err := d.CheckBinaries(); err != nil {
		return nil, err
	}
	c, raw, p, err := d.LoadInputs()
	if err != nil {
		return nil, err
	}
	if initialReservation(c) > c.Limits.MaxStoreBytes {
		return nil, ErrDeployment
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, ErrDeployment
	}
	id := strings.TrimSpace(string(boot))
	if artifact.ValidateID(id) != nil {
		return nil, ErrDeployment
	}
	return &Dispatcher{deployment: d, config: c, configBytes: raw, pinned: p, manager: roleManager{deployment: d, config: c, bootID: id, hostPIDNamespace: launcherPIDNamespace(syscall.Stat)}, jobs: map[string]*jobState{}, identities: map[build.Identity]string{}, worker: make(chan struct{}, 1)}, nil
}

func (d *Dispatcher) Lifetime() time.Duration {
	// Capture timeout (+75), terminal-ACK drain (+60), finalization drain (+60),
	// finish (+60) and summary (+15), with bounded socket-write slack.
	return time.Duration(d.config.Capture.DurationSeconds+d.config.Limits.FinalizationSeconds+300) * time.Second
}

func (d *Dispatcher) ControlLimits() (int, int) {
	return d.config.Limits.MaxOperations, d.config.MaxInflight + 3
}

func (d *Dispatcher) Header() InputHeader {
	return InputHeader{Version: "role/v1", SessionID: d.layout.ID, ConfigPath: d.layout.ConfigPath, ConfigDigest: acquire.Hash(d.configBytes)}
}

func fail(code string) monitor.Reply { return monitor.Reply{State: "FAILED", Code: code} }

func (d *Dispatcher) Execute(ctx context.Context, q monitor.Request, notify func(monitor.Reply)) monitor.Reply {
	if q.Validate() != nil {
		return fail("INVALID_REQUEST")
	}
	if q.Operation == monitor.OpenSession {
		return d.open(q)
	}
	if q.Operation == monitor.AuthCheck {
		return d.auth(ctx, q)
	}
	d.mu.Lock()
	valid := d.opened && !d.finished && !d.fatal && q.Session == d.layout.ID
	d.mu.Unlock()
	if !valid {
		r := fail("INVALID_SESSION")
		r.Session = q.Session
		return r
	}
	var r monitor.Reply
	switch q.Operation {
	case monitor.StartCapture:
		r = d.capture(ctx, notify)
	case monitor.Discover:
		r = d.discover(ctx, q.Page)
	case monitor.ProcessCapture:
		r = d.processCapture(ctx)
	case monitor.EvaluateCheckpoint:
		r = d.evaluateCheckpoint(ctx)
	case monitor.FetchJob, monitor.ProcessArtifacts, monitor.Finalize, monitor.Assess:
		r = d.jobOperation(ctx, q)
	case monitor.FinishSession:
		r = d.finish(ctx)
	default:
		r = fail("INVALID_REQUEST")
	}
	r.Session = q.Session
	return r
}

func (d *Dispatcher) open(q monitor.Request) monitor.Reply {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.opened || d.finished || d.authUsed {
		return fail("INVALID_SESSION")
	}
	if q.ConfigDigest != acquire.Hash(d.configBytes) || q.PolicyDigest != d.pinned.Reference().Digest {
		return fail("CONFIG_CHANGED")
	}
	if err := d.initialize(); err != nil {
		return fail("SETUP_FAILED")
	}
	return monitor.Reply{Session: d.layout.ID, State: "COMPLETED", ReportChannel: d.layout.Assessment.Path, SummaryChannel: d.layout.Summary.Path}
}

func (d *Dispatcher) initialize() error {
	state, err := BeginState(d.deployment)
	if err != nil {
		return err
	}
	d.state = state
	d.layout, err = d.deployment.CreateLayout(d.configBytes, d.pinned.Bytes())
	if err != nil {
		d.fatal = true
		return err
	}
	var ns syscall.Stat_t
	if syscall.Stat("/proc/self/ns/net", &ns) != nil {
		d.fatal = true
		return ErrDeployment
	}
	d.bootstrap, err = d.deployment.CreateJob(d.layout, ns.Ino)
	if err != nil {
		d.fatal = true
		return err
	}
	// Reserve private role metadata, per-job reports/manifests and shared runtime
	// output before accepting work. These are support limits, not v1 validity.
	d.reserved = initialReservation(d.config)
	d.opened = true
	d.start = time.Now().UTC()
	return nil
}

func initialReservation(c monitor.Config) int64 {
	reserved := c.Capture.MaxBytes + correlate.MaxEvidenceBytes + int64(c.Limits.MaxOperations)*((3<<20)+8192) + int64(c.Limits.MaxJobs)*(12<<20)
	if c.Capture.CheckpointSeconds > 0 {
		reserved += collect.MaxCheckpointWritesBytes
	}
	return reserved
}

func (d *Dispatcher) writeInput(value any) (string, error) {
	b, err := json.Marshal(value)
	if err != nil {
		return "", ErrDeployment
	}
	if len(b) > 2<<20 {
		return "", errors.Join(ErrDeployment, errRoleInputLimit)
	}
	base, err := openBase(d.layout.Root, 0755)
	if err != nil {
		return "", err
	}
	defer func() { _ = base.Close() }()
	name := opaque("input") + ".json"
	if err = writeExclusive(base, name, b, 0444); err != nil {
		return "", err
	}
	return filepath.Join(d.layout.Root, name), nil
}

func (d *Dispatcher) invoke(ctx context.Context, i roleInvocation, value any, notify func(monitor.Reply)) ([]byte, error) {
	path, err := d.writeInput(value)
	if err != nil {
		return nil, err
	}
	i.InputPath, i.Layout = path, d.layout
	b, err := d.manager.run(ctx, i, notify)
	if errors.Is(err, ErrCleanup) {
		d.mu.Lock()
		d.fatal = true
		d.mu.Unlock()
	}
	return b, err
}

func (d *Dispatcher) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.state == nil {
		return nil
	}
	clean := !d.fatal && !d.busyLocked()
	return d.state.Close(clean)
}

func (d *Dispatcher) busyLocked() bool {
	if d.captureBusy || d.processingBusy || d.discoverBusy || d.authBusy || d.checkpointBusy {
		return true
	}
	for _, j := range d.jobs {
		if j.busy {
			return true
		}
	}
	return false
}

func (d *Dispatcher) finish(ctx context.Context) monitor.Reply {
	for ctx.Err() == nil {
		d.mu.Lock()
		busy := d.busyLocked()
		if !busy {
			d.finished = true
			d.mu.Unlock()
			if d.Close() != nil {
				return fail("CLEANUP_UNCONFIRMED")
			}
			return monitor.Reply{State: "COMPLETED"}
		}
		d.mu.Unlock()
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return fail("CANCELED")
}
