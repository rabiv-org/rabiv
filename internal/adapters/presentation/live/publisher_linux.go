package live

import (
	"context"
	"math"
	"sync"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/presentation"
)

type Publisher struct {
	acc           *presentation.Accumulator
	owner         func(context.Context) (presentation.Identity, error)
	write         func(context.Context, presentation.Snapshot) error
	diagnose      func(string)
	closing, done chan struct{}
	cancel        context.CancelFunc
	once          sync.Once
}

func StartPublisher(acc *presentation.Accumulator, c Config, diagnose func(string)) *Publisher {
	p := &Publisher{acc: acc, owner: ownedInvocation, write: func(ctx context.Context, s presentation.Snapshot) error { return writeSnapshot(ctx, s, c) }, diagnose: diagnose, closing: make(chan struct{}), done: make(chan struct{})}
	p.start()
	return p
}

func (p *Publisher) start() {
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	go p.run(ctx)
}

func (p *Publisher) Close() {
	p.once.Do(func() { close(p.closing) })
	timer := time.NewTimer(200 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-p.done:
	case <-timer.C:
	}
	p.cancel()
}

func (p *Publisher) run(ctx context.Context) {
	defer close(p.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	dirty := false
	var sequence uint64
	var lastAttempt, lastSuccess, lastDiagnostic time.Time
	publish := func() {
		now := time.Now()
		if now.Sub(lastAttempt) < time.Second {
			return
		}
		lastAttempt = now
		s := p.acc.Freeze()
		if s.SessionID == "" {
			return
		}
		identity, err := p.owner(ctx)
		if err == nil && sequence < math.MaxUint64 {
			identity.SessionID = s.SessionID
			s.Identity = identity
			next, at := sequence+1, time.Now().UTC()
			s.Sequence, s.UpdatedAt = &next, &at
			err = p.write(ctx, s)
			if err == nil {
				sequence = next
				lastSuccess = now
				dirty = false
				return
			}
		}
		if p.diagnose != nil && now.Sub(lastDiagnostic) >= time.Minute {
			p.diagnose("PRESENTATION_UNAVAILABLE")
			lastDiagnostic = now
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.closing:
			publish()
			return
		case <-p.acc.Changed():
			dirty = true
			publish()
		case <-ticker.C:
			if dirty || time.Since(lastSuccess) >= 2*time.Second {
				publish()
			}
		}
	}
}
