package live

import (
	"context"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
)

func TestBlockedPublisherCannotHoldObserverAndShutdownIsBounded(t *testing.T) {
	a := presentation.NewAccumulator(128)
	a.Observe(monitor.Observation{SessionID: "session", Phase: "STARTING"})
	entered, release := make(chan struct{}), make(chan struct{})
	p := &Publisher{acc: a, owner: func(context.Context) (presentation.Identity, error) { return frameFixture().Identity, nil }, write: func(context.Context, presentation.Snapshot) error { close(entered); <-release; return nil }, closing: make(chan struct{}), done: make(chan struct{})}
	p.start()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("write not started")
	}
	updated := make(chan struct{})
	go func() {
		a.Observe(monitor.Observation{SessionID: "session", Job: &monitor.ObservedJob{ID: "21", Name: "normal", CIStatus: "running", Binding: "MATCHED", State: "ADMITTED"}})
		close(updated)
	}()
	select {
	case <-updated:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("I/O held observer lock")
	}
	start := time.Now()
	p.Close()
	if time.Since(start) > time.Second {
		close(release)
		t.Fatal("shutdown waited indefinitely")
	}
	close(release)
	select {
	case <-p.done:
	case <-time.After(time.Second):
		t.Fatal("publisher leaked after release")
	}
}

func TestFailedOpenHasNoPublicationOrOwnerQuery(t *testing.T) {
	a := presentation.NewAccumulator(128)
	queried := false
	p := &Publisher{acc: a, owner: func(context.Context) (presentation.Identity, error) {
		queried = true
		return presentation.Identity{}, presentation.ErrUnavailable
	}, write: func(context.Context, presentation.Snapshot) error {
		t.Error("publication without admission")
		return nil
	}, closing: make(chan struct{}), done: make(chan struct{})}
	p.start()
	p.Close()
	if queried {
		t.Fatal("failed OPEN claimed publisher ownership")
	}
}
