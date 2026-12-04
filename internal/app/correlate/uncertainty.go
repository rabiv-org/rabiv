package correlate

import (
	"slices"
	"sort"
	"time"

	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
)

// UncertaintyContext separates capture faults from metadata relevance. It is a
// producer claim bound to the original capture reference, not an independent
// replay or proof of coverage. Result retains every original gap and event.
type UncertaintyContext struct {
	HostPIDNamespace HostPIDNamespace           `json:"host_pid_namespace,omitzero"`
	Window           evidence.ObservationWindow `json:"window"`
	CaptureGaps      []evidence.Gap             `json:"capture_gaps"`
	Jobs             []JobUncertainty           `json:"jobs"`
}

type JobUncertainty struct {
	Build    build.Identity `json:"build"`
	Metadata []RoleGap      `json:"metadata"`
}

type RoleGap struct {
	Role build.ContainerRole `json:"role"`
	Code evidence.GapCode    `json:"code"`
}

// At most 1024 targets, 15 role/code pairs per target, and five capture gaps.
// Identity bytes are a subset of the existing aggregate target budget.
const MaxUncertaintyBytes int64 = MaxTargetBytes + 1024*2048 + 1024

// DescribeUncertainty does not change attribution or process linkage. Metadata
// claims are merged by the same epoch helper as Resolve; all IDs/epochs remain
// in Resolve's competing index, including expired and unrelated containers.
func DescribeUncertainty(c Capture, targets []build.Context, runner string) UncertaintyContext {
	u := captureUncertainty(c, targets)
	byID := metadataTimelines(c)
	for _, timeline := range byID {
		for _, e := range timeline.epochs {
			u.describeEpoch(c.Window, e, targets, runner)
		}
	}
	for _, o := range c.Containers {
		if o.StartedAt == nil && !byID[o.ID].accounted(o) {
			u.metadataGap(o, evidence.ScopeMetadataUnavailable)
		}
	}
	for i := range u.Jobs {
		sort.Slice(u.Jobs[i].Metadata, func(a, b int) bool {
			x, y := u.Jobs[i].Metadata[a], u.Jobs[i].Metadata[b]
			return x.Role < y.Role || x.Role == y.Role && x.Code < y.Code
		})
	}
	sort.Slice(u.CaptureGaps, func(i, j int) bool { return u.CaptureGaps[i].Code < u.CaptureGaps[j].Code })
	return u
}

func captureUncertainty(c Capture, targets []build.Context) UncertaintyContext {
	u := UncertaintyContext{Window: c.Window, CaptureGaps: []evidence.Gap{}, Jobs: make([]JobUncertainty, len(targets))}
	if c.HostPIDNamespace != 0 {
		u.HostPIDNamespace = HostPIDNamespace{Inum: c.HostPIDNamespace, HostID: c.HostID, BootID: c.BootID, CaptureID: c.CaptureID}
	}
	for i, t := range targets {
		u.Jobs[i] = JobUncertainty{Build: t.Identity, Metadata: []RoleGap{}}
	}
	for _, g := range c.Gaps {
		u.captureGap(g.Code)
	}
	if c.Interrupted || c.Dropped > 0 {
		u.captureGap(evidence.ObservationInterrupted)
	}
	for _, e := range c.Events {
		if e.NativeKind == "process_throttle" || e.Kind == SourceLoss && e.LossCount != nil && *e.LossCount > 0 {
			u.captureGap(evidence.ObservationInterrupted)
		}
	}
	return u
}

func (u *UncertaintyContext) describeEpoch(window evidence.ObservationWindow, e *epoch, targets []build.Context, runner string) {
	if e.contradictory {
		u.captureGap(evidence.AmbiguousScope)
		return
	}
	o := e.claim
	if o.FinishedAt != nil && o.FinishedAt.Before(window.From) || o.StartedAt.After(window.Until) {
		return
	}
	n := correlationNotes{gaps: map[evidence.GapCode]bool{}, counts: map[string]uint64{}}
	if runnerConsistent(o, runner, &n) {
		_, _ = associateBuild(o, targets, &n)
	}
	for code := range n.gaps {
		u.metadataGap(o, code)
	}
}

func metadataTimelines(c Capture) map[string]*metadataTimeline {
	notes := correlationNotes{gaps: map[evidence.GapCode]bool{}, counts: map[string]uint64{}}
	byID := map[string]*metadataTimeline{}
	for id, epochs := range collectEpochs(c, &notes) {
		t := &metadataTimeline{}
		for _, e := range epochs {
			t.epochs = append(t.epochs, e)
		}
		sort.Slice(t.epochs, func(i, j int) bool { return t.epochs[i].claim.StartedAt.Before(*t.epochs[j].claim.StartedAt) })
		byID[id] = t
	}
	for _, o := range c.Containers {
		t := byID[o.ID]
		if o.Action == "start" {
			t.starts = append(t.starts, o.At)
		}
		if o.Action == "create" && (t.created == nil || o.At.Before(*t.created)) {
			at := o.At
			t.created = &at
		}
	}
	for _, t := range byID {
		slices.SortFunc(t.starts, time.Time.Compare)
	}
	return byID
}

func (u *UncertaintyContext) captureGap(code evidence.GapCode) {
	g := evidence.Gap{Code: code}
	if !slices.Contains(u.CaptureGaps, g) {
		u.CaptureGaps = append(u.CaptureGaps, g)
	}
}

func (u *UncertaintyContext) metadataGap(o Container, code evidence.GapCode) {
	// Partial labels cannot exclude any job. Fully identified foreign jobs can
	// be excluded from these targets, without authenticating their labels.
	if o.JobID == "" || o.ProjectID == "" {
		u.captureGap(code)
		return
	}
	for i := range u.Jobs {
		j := &u.Jobs[i]
		if j.Build.ProjectID != o.ProjectID || j.Build.JobID != o.JobID {
			continue
		}
		g := RoleGap{Role: role(o.RawRole), Code: code}
		if !slices.Contains(j.Metadata, g) {
			j.Metadata = append(j.Metadata, g)
		}
	}
}

type metadataTimeline struct {
	epochs  []*epoch
	starts  []time.Time
	created *time.Time
}

// Lifecycle notifications carry no State.StartedAt; they are not failed inspect
// snapshots. Require independent state witnesses, never fill a missing timestamp
// from a notification. Unwitnessed starts/restarts remain metadata uncertainty.
func (t *metadataTimeline) accounted(o Container) bool {
	if len(t.epochs) == 0 {
		return false
	}
	i := sort.Search(len(t.epochs), func(i int) bool { return t.epochs[i].claim.StartedAt.After(o.At) }) - 1
	if i < 0 {
		first := t.epochs[0]
		claim := first.claim
		if first.contradictory || mergeLabels(&claim, o) {
			return false
		}
		return t.created != nil && !o.At.Before(*t.created) && (o.Action == "" || o.Action == "create" || o.Action == "other")
	}
	e := t.epochs[i]
	claim := e.claim
	if e.contradictory || mergeLabels(&claim, o) {
		return false
	}
	switch o.Action {
	case "start":
		n := sort.Search(len(t.starts), func(i int) bool { return !t.starts[i].Before(o.At) })
		return n == 0 || t.starts[n-1].Before(*e.claim.StartedAt)
	case "die", "destroy":
		return e.claim.FinishedAt != nil && !e.claim.FinishedAt.After(o.At)
	case "other":
		return true // No lifecycle-state assertion is made by this action.
	}
	return false
}
