package launcher

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

func TestOperationBudgetIncludesTerminalACKAndCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		c := newClient(b)
		defer func() { _ = c.Close() }()
		server, stop := context.WithCancel(context.Background())
		defer stop()
		var busy atomic.Bool
		e := execution(func(ctx context.Context, q monitor.Request, _ func(monitor.Reply)) monitor.Reply {
			busy.Store(true)
			<-ctx.Done()
			time.Sleep(4 * time.Second)
			busy.Store(false)
			return monitor.Reply{Session: q.Session, State: "PARTIAL", Reference: &artifact.ObjectReference{ID: "partial", Digest: acquire.Hash(nil)}}
		})
		done := make(chan error, 1)
		go func() { done <- serve(server, a, false, 10, 1, e) }()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		start := time.Now()
		r, err := c.Execute(ctx, monitor.Request{Operation: monitor.FetchJob, Session: "s", Job: "j"}, nil)
		if time.Since(start) > 10*time.Second {
			t.Fatal("terminal ACK wait exceeded total operation budget")
		}
		if busy.Load() || !errors.Is(err, context.DeadlineExceeded) || r.Reference == nil {
			t.Fatalf("cleanup or partial ACK lost: busy=%v reply=%+v err=%v", busy.Load(), r, err)
		}
		_ = c.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestUnconfirmedCleanupCannotBorrowNextPhaseBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		c := newClient(b)
		defer func() { _ = c.Close() }()
		server, stop := context.WithCancel(context.Background())
		defer stop()
		e := execution(func(ctx context.Context, q monitor.Request, _ func(monitor.Reply)) monitor.Reply {
			<-ctx.Done()
			time.Sleep(20 * time.Second)
			return monitor.Reply{Session: q.Session, State: "PARTIAL"}
		})
		done := make(chan error, 1)
		go func() { done <- serve(server, a, false, 10, 1, e) }()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		start := time.Now()
		_, err := c.Execute(ctx, monitor.Request{Operation: monitor.FetchJob, Session: "s", Job: "j"}, nil)
		if time.Since(start) > 10*time.Second || !errors.Is(err, ErrCleanup) {
			t.Fatalf("deadline/cleanup classification: elapsed=%v err=%v", time.Since(start), err)
		}
		select {
		case <-c.done:
		default:
			t.Fatal("unsafe connection remained reusable")
		}
		_ = c.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestRequestWriteAdmissionUsesOperationBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer func() { _ = a.Close() }()
		c := newClient(b)
		defer func() { _ = c.Close() }()
		c.writeGate <- struct{}{} // Another request currently owns the writer.
		defer func() { <-c.writeGate }()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		start := time.Now()
		_, err := c.Execute(ctx, monitor.Request{Operation: monitor.FetchJob, Session: "s", Job: "j"}, nil)
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
			t.Fatalf("write admission escaped operation budget: %v %v", time.Since(start), err)
		}
		select {
		case <-c.done:
			t.Fatal("a request that wrote no bytes closed the connection")
		default:
		}
	})
}

func TestCancellationUnblocksRequestWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer func() { _ = a.Close() }()
		c := newClient(b)
		defer func() { _ = c.Close() }()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := c.Execute(ctx, monitor.Request{Operation: monitor.FetchJob, Session: "s", Job: "j"}, nil)
			done <- err
		}()
		synctest.Wait() // The peer never reads the request frame.
		start := time.Now()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) || time.Since(start) != 0 {
			t.Fatalf("blocked write did not honor cancellation: %v %v", time.Since(start), err)
		}
		select {
		case <-c.done:
		default:
			t.Fatal("a possibly partial request frame left the connection reusable")
		}
	})
}
