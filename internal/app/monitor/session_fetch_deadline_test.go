package monitor

import (
	"context"
	"sync"
	"testing"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

// slowFetchControl serves two discovered jobs. The slow job's Fetch blocks until
// its context expires; the other job's Fetch completes. It records whether the
// shared runtime correlation step got a live context afterwards.
type slowFetchControl struct {
	fast, slow       RegisteredJob
	ready, polled    chan struct{}
	once             sync.Once
	runtimeProcessed bool
}

func (c *slowFetchControl) Close() error { return nil }

func (c *slowFetchControl) Execute(ctx context.Context, q Request, notify func(Reply)) (Reply, error) {
	switch q.Operation {
	case OpenSession:
		return Reply{State: "COMPLETED", Session: "session", ReportChannel: "assessments", SummaryChannel: "summary"}, nil
	case StartCapture:
		close(c.ready)
		if notify != nil {
			notify(Reply{State: "READY"})
		}
		select {
		case <-c.polled:
		case <-ctx.Done():
			return Reply{}, ctx.Err()
		}
		return Reply{State: "COMPLETED", Reference: &artifact.ObjectReference{ID: "capture", Digest: acquire.Hash([]byte("capture"))}}, nil
	case Discover:
		c.once.Do(func() { close(c.polled) })
		return Reply{State: "COMPLETED", Jobs: []RegisteredJob{c.fast, c.slow}}, nil
	case FetchJob:
		if q.Job == c.slow.Handle {
			<-ctx.Done()
			return Reply{}, ctx.Err()
		}
		return Reply{State: "COMPLETED"}, nil
	case ProcessCapture:
		if ctx.Err() != nil {
			return Reply{}, ctx.Err()
		}
		c.runtimeProcessed = true
		return Reply{State: "COMPLETED"}, nil
	case Assess:
		return Reply{State: "COMPLETED", Reference: &artifact.ObjectReference{ID: "assessment-" + q.Job, Digest: acquire.Hash([]byte("report"))}}, nil
	default:
		return Reply{State: "COMPLETED"}, nil
	}
}

// One slow per-job Fetch must not consume the deadline of the shared runtime
// correlation. The fast job's already-fetched metadata is independent of the
// slow job, so its runtime evidence must still be correlated before the
// processing deadline expires.
func TestSlowFetchCannotStarveIndependentRuntimeProcessing(t *testing.T) {
	e, base, _ := engineFixture(t)
	fast := base.job
	slow := base.job
	slow.Handle = "slow"
	slow.Metadata.Build.Identity.JobID = "22"
	control := &slowFetchControl{fast: fast, slow: slow, ready: make(chan struct{}), polled: make(chan struct{})}
	e.Control = control
	s, _, _ := e.Run(context.Background())
	if !control.runtimeProcessed {
		t.Fatalf("slow fetch consumed runtime processing deadline: summary=%+v", s)
	}
}
