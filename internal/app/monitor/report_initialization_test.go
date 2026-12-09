package monitor

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

type unavailableReports struct {
	Reports
	err error
}

type stalledFinalizationControl struct{ Control }

func (c stalledFinalizationControl) Execute(ctx context.Context, q Request, notify func(Reply)) (Reply, error) {
	switch q.Operation {
	case FetchJob, ProcessArtifacts, FinishSession:
		<-ctx.Done()
		return Reply{}, ctx.Err()
	default:
		return c.Control.Execute(ctx, q, notify)
	}
}

type deadlineSummaryReports struct {
	Reports
	deadline time.Time
	called   bool
}

func (r *deadlineSummaryReports) PutSummary(ctx context.Context, s Summary) (artifact.ObjectReference, error) {
	r.called = true
	r.deadline, _ = ctx.Deadline()
	// Persistence still has usable capacity after FinishSession times out.
	time.Sleep(10 * time.Millisecond)
	if ctx.Err() != nil {
		return artifact.ObjectReference{}, ctx.Err()
	}
	return r.Reports.PutSummary(ctx, s)
}

func TestFinalizationReservesFinishAndSummaryBudget(t *testing.T) {
	for _, seconds := range []int{1, 300} {
		synctest.Test(t, func(t *testing.T) {
			e, c, r := engineFixture(t)
			e.Config.Limits.FinalizationSeconds = seconds
			e.Control = stalledFinalizationControl{c}
			reports := &deadlineSummaryReports{Reports: r}
			e.Reports = reports
			start := time.Now()
			end := start.Add(time.Duration(seconds) * time.Second)
			s, ref, err := e.Run(context.Background())
			if !errors.Is(err, ErrSession) || ref.ID != "summary" || !reports.called || time.Now().After(end) || reports.deadline.After(end) {
				t.Fatalf("finalization escaped its budget or lost summary: elapsed=%v ref=%+v deadline=%v err=%v", time.Since(start), ref, reports.deadline, err)
			}
			if len(s.Jobs) != 1 || s.Jobs[0].State != "ASSESSED" || !slices.Contains(s.Codes, "CLEANUP_UNCONFIRMED") || !slices.Contains(s.Jobs[0].Codes, "FETCH_FAILED") || !slices.Contains(s.Jobs[0].Codes, "WORKER_FAILED") {
				t.Fatalf("independent assessment or failures lost: %+v", s)
			}
		})
	}
}

func (r unavailableReports) Open(string, string, string) error { return r.err }

func TestReportInitializationFailureFinishesOpenedSession(t *testing.T) {
	for _, failFinish := range []bool{false, true} {
		e, c, reports := engineFixture(t)
		original := errors.New("report channel unavailable")
		e.Reports = unavailableReports{Reports: reports, err: original}
		if failFinish {
			c.fail = FinishSession
		}
		s, ref, err := e.Run(context.Background())
		if !errors.Is(err, original) || ref.ID != "" {
			t.Fatal("report failure changed or produced an ACK", err)
		}
		c.mu.Lock()
		ops := slices.Clone(c.operations)
		c.mu.Unlock()
		if !slices.Equal(ops, []Operation{OpenSession, FinishSession}) {
			t.Fatalf("opened session was not explicitly released: %v", ops)
		}
		if slices.Contains(s.Codes, "CLEANUP_UNCONFIRMED") != failFinish {
			t.Fatalf("cleanup outcome hidden: %v", s.Codes)
		}
		if failFinish && !errors.Is(err, ErrSession) {
			t.Fatal("unconfirmed cleanup missing from returned error")
		}
	}
}
