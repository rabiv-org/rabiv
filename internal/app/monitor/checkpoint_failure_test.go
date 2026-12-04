package monitor

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type checkpointFailureControl struct {
	*liveControl
	mu                           sync.Mutex
	pending                      sync.WaitGroup
	code                         string
	delayCleanup                 bool
	discoveries, finalOperations int
}

func (c *checkpointFailureControl) Execute(ctx context.Context, q Request, notify func(Reply)) (Reply, error) {
	switch q.Operation {
	case Discover:
		c.mu.Lock()
		c.discoveries++
		c.mu.Unlock()
		if c.code == "RESOURCE_EXHAUSTED" {
			return Reply{State: "FAILED", Code: c.code}, nil
		}
	case EvaluateCheckpoint:
		c.pending.Add(1)
		defer c.pending.Done()
		if c.delayCleanup {
			<-ctx.Done()
			time.Sleep(160 * time.Second)
			return Reply{}, ctx.Err()
		}
		return Reply{State: "FAILED", Code: c.code}, nil
	case ProcessCapture, FetchJob, ProcessArtifacts, Finalize, Assess:
		c.mu.Lock()
		c.finalOperations++
		c.mu.Unlock()
	}
	return c.liveControl.Execute(ctx, q, notify)
}

func TestOperationExhaustionStopsBackgroundPollingAndPreservesFinalization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, live := liveEngine(t, 30)
		c := &checkpointFailureControl{liveControl: live, code: "RESOURCE_EXHAUSTED"}
		e.Control = c
		s, ref, err := e.Run(context.Background())
		c.mu.Lock()
		defer c.mu.Unlock()
		if !errors.Is(err, ErrSession) || ref.ID != "summary" || !s.DiscoveryIncomplete || c.discoveries != 1 || c.finalOperations == 0 || len(s.Jobs) != 0 {
			t.Fatalf("operation reserve consumed by polling: summary=%+v calls=%d finals=%d err=%v", s, c.discoveries, c.finalOperations, err)
		}
	})
}

func TestShortCaptureRetainsFinalAssessmentWithoutUnsafeEarlyDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, c := liveEngine(t, 60)
		s, ref, err := e.Run(context.Background())
		if err != nil || ref.ID != "summary" || c.evaluations != 0 || s.Provisional.Skipped == 0 || !slices.Contains(s.Provisional.Codes, "INSUFFICIENT_CHECKPOINT_DEADLINE") || len(s.Jobs) != 1 || s.Jobs[0].State != "ASSESSED" {
			t.Fatalf("short session rejected, hid its limit or lost final assessment: %+v err=%v", s, err)
		}
	})
}

func TestUnconfirmedCheckpointCleanupDoesNotAdvanceFinalRoles(t *testing.T) {
	for _, mode := range []string{"helper_failed", "terminal_ack_missing"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, live := liveEngine(t, 180)
				c := &checkpointFailureControl{liveControl: live, code: "CLEANUP_UNCONFIRMED", delayCleanup: mode == "terminal_ack_missing"}
				defer c.pending.Wait()
				e.Control = c
				start := time.Now()
				s, ref, err := e.Run(context.Background())
				c.mu.Lock()
				defer c.mu.Unlock()
				if !errors.Is(err, ErrSession) || ref.ID != "summary" || !slices.Contains(s.Codes, "BACKGROUND_CLEANUP_UNCONFIRMED") || c.finalOperations != 0 || time.Since(start) > 480*time.Second {
					t.Fatalf("unsafe or unbounded finalization: summary=%+v finals=%d elapsed=%v err=%v", s, c.finalOperations, time.Since(start), err)
				}
				if len(s.Jobs) != 1 || s.Jobs[0].State != "INCOMPLETE" || s.CaptureRef == nil {
					t.Fatalf("independent state/reference lost: %+v", s)
				}
			})
		})
	}
}
