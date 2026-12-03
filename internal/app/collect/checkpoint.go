package collect

import (
	"context"
	"slices"
	"sort"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
)

const (
	MaxCheckpoints                   = 24
	MaxCheckpointCaptureBytes  int64 = 16 << 20
	MaxCheckpointRecords             = 10000
	MaxCheckpointDiagnostics         = 10000
	MaxCheckpointEvidenceBytes int64 = 32 << 20
	MaxCheckpointMetadataBytes int64 = 2 << 20
	MaxCheckpointReportBytes   int64 = 1 << 20
	MaxCheckpointWritesBytes   int64 = 1536 << 20
	checkpointPublishTimeout         = 30 * time.Second
)

// Snapshot is an immutable accumulated prefix. Until marks the receiving cut,
// not a sensor watermark: queued observations and later metadata can change
// attribution. CaptureID remains the session capture identity; the publisher
// must assign a distinct immutable object ID for each sequence.
type Snapshot struct {
	Sequence int
	Capture  correlate.Capture
}

type CheckpointStats struct {
	Attempts  int  `json:"attempts"`
	Committed int  `json:"committed"`
	Coalesced int  `json:"coalesced"`
	Skipped   int  `json:"skipped"`
	Exhausted bool `json:"exhausted"`
	Failed    int  `json:"failed"`
}

// CheckpointConfig enables optional provisional publication. Publish runs
// outside capture's receiver and must honor cancellation and release the
// snapshot before returning. Completed runs once, after the publisher joins.
// Publication failure never discards admitted final observations.
type CheckpointConfig struct {
	Interval  time.Duration
	Publish   func(context.Context, Snapshot) error
	Completed func(CheckpointStats)
}

func (c *CheckpointConfig) valid() bool {
	return c.Interval > 0 && c.Interval <= time.Hour && c.Publish != nil
}

func (c *CheckpointConfig) interval(duration time.Duration) time.Duration {
	// Round up so timer cadence alone never requests more than the finite
	// session budget. Busy work is coalesced independently.
	seconds := (duration + time.Second - 1) / time.Second
	return max(c.Interval, 5*time.Second, (seconds+MaxCheckpoints-1)/MaxCheckpoints*time.Second)
}

type checkpointState struct {
	config       *CheckpointConfig
	stats        CheckpointStats
	ticker       *time.Ticker
	jobs         chan Snapshot
	finished     chan error
	done         chan struct{}
	cancel       context.CancelFunc
	busy         bool
	pending      bool
	lastRevision uint64
	closed       bool
}

func startCheckpoints(ctx context.Context, c *CheckpointConfig, duration time.Duration) *checkpointState {
	if c == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	p := &checkpointState{config: c, ticker: time.NewTicker(c.interval(duration)), jobs: make(chan Snapshot, 1), finished: make(chan error, 1), done: make(chan struct{}), cancel: cancel}
	go func() {
		defer close(p.done)
		for snapshot := range p.jobs {
			work, stop := context.WithTimeout(ctx, checkpointPublishTimeout)
			err := work.Err()
			if err == nil {
				err = c.Publish(work, snapshot)
			}
			stop()
			p.finished <- err
		}
	}()
	return p
}

func (p *checkpointState) ticks() <-chan time.Time {
	if p == nil {
		return nil
	}
	return p.ticker.C
}

func (p *checkpointState) results() <-chan error {
	if p == nil {
		return nil
	}
	return p.finished
}

func (p *checkpointState) complete(err error) {
	p.busy = false
	if err != nil {
		p.stats.Failed++
	} else {
		p.stats.Committed++
	}
}

func (p *checkpointState) close() {
	if p == nil || p.closed {
		return
	}
	p.closed = true
	p.ticker.Stop()
	p.cancel()
	close(p.jobs)
	<-p.done
	if p.busy {
		p.complete(<-p.finished)
	}
	if p.pending {
		p.stats.Skipped++
	}
	if p.config.Completed != nil {
		p.config.Completed(p.stats)
	}
}

func (s *captureState) requestCheckpoint() {
	p := s.checkpoints
	if p == nil || p.stats.Exhausted {
		return
	}
	if p.busy {
		p.stats.Coalesced++
		p.pending = true
		return
	}
	if !s.ready || s.revision == p.lastRevision {
		p.stats.Skipped++
		return
	}
	bytes, records, diagnostics := s.budget.Usage()
	if p.stats.Attempts >= MaxCheckpoints || bytes > MaxCheckpointCaptureBytes || records > MaxCheckpointRecords || diagnostics > MaxCheckpointDiagnostics {
		p.stats.Exhausted = true
		p.stats.Skipped++
		return
	}
	p.stats.Attempts++
	p.lastRevision = s.revision
	p.busy = true
	p.jobs <- Snapshot{Sequence: p.stats.Attempts, Capture: s.freezeCheckpoint()}
}

func (s *captureState) completeCheckpoint(err error) {
	s.checkpoints.complete(err)
	if s.checkpoints.pending {
		s.checkpoints.pending = false
		s.requestCheckpoint()
	}
}

func (s *captureState) freezeCheckpoint() correlate.Capture {
	c := s.snapshot
	c.Window.Until = time.Now().UTC()
	c.Containers = slices.Clone(c.Containers)
	for i := range c.Containers {
		c.Containers[i].StartedAt = cloneTime(c.Containers[i].StartedAt)
		c.Containers[i].FinishedAt = cloneTime(c.Containers[i].FinishedAt)
	}
	c.Events = slices.Clone(c.Events)
	for i := range c.Events {
		if v := c.Events[i].LossCount; v != nil {
			n := *v
			c.Events[i].LossCount = &n
		}
	}
	c.Gaps = make([]evidence.Gap, 0, len(s.gaps))
	for code := range s.gaps {
		c.Gaps = append(c.Gaps, evidence.Gap{Code: code})
	}
	sort.Slice(c.Gaps, func(i, j int) bool { return c.Gaps[i].Code < c.Gaps[j].Code })
	c.Diagnostics = make([]correlate.Diagnostic, 0, len(s.counts))
	for code, n := range s.counts {
		c.Diagnostics = append(c.Diagnostics, correlate.Diagnostic{Code: code, Count: n})
	}
	sort.Slice(c.Diagnostics, func(i, j int) bool { return c.Diagnostics[i].Code < c.Diagnostics[j].Code })
	return c
}

func cloneTime(v *time.Time) *time.Time {
	if v == nil {
		return nil
	}
	t := *v
	return &t
}
