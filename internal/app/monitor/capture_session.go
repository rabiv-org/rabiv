package monitor

import (
	"context"
	"errors"
	"sync"
	"time"
)

type operationCompletion struct {
	reply Reply
	err   error
}

// Only the capture loop consumes results or changes session state. Each role
// has one buffered completion slot, including while finalization drains it.
type sessionActivities struct {
	discovery           <-chan operationCompletion
	stopDiscovery       context.CancelFunc
	page                int
	checkpoint          <-chan checkpointCompletion
	stopCheckpoint      context.CancelFunc
	pending             bool
	end                 time.Time
	alerts              map[string]bool
	sequence            int
	backgroundExhausted bool
	unsafe              bool
	captureCompleted    bool
}

func (a *sessionActivities) stopAfterCaptureLoop() {
	if !a.captureCompleted {
		a.cancel()
		return
	}

	if a.stopCheckpoint != nil {
		a.stopCheckpoint()
	}
}

func (s *sessionState) recordCaptureCompletion(result operationCompletion) {
	s.summary.CaptureRef = result.reply.Reference
	s.summary.Provisional.Capture = result.reply.Checkpoints

	if result.reply.Code == "CHECKPOINT_DESCRIPTOR_INVALID" {
		s.summary.Provisional.note(result.reply.Code)
	}

	if result.err != nil || result.reply.State != "COMPLETED" {
		s.summary.Codes = append(s.summary.Codes, "RUNTIME_FAILED")
	}

	s.live.captureCompleted = result.err == nil && result.reply.State == "COMPLETED"
}

func (e Engine) captureAndDiscover(ctx context.Context, s *sessionState) {
	nominalEnd := time.Now().Add(time.Duration(e.Config.Capture.DurationSeconds) * time.Second)
	nominalStart := nominalEnd.Add(-time.Duration(e.Config.Capture.DurationSeconds) * time.Second)
	e.observe(Observation{SessionID: s.summary.SessionID, NominalStart: &nominalStart, NominalEnd: &nominalEnd, DurationSeconds: e.Config.Capture.DurationSeconds})
	captureCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Duration(e.Config.Capture.DurationSeconds+75)*time.Second)
	defer cancel()
	ready, done := e.startCapture(captureCtx, s.summary.SessionID)
	s.live = &sessionActivities{alerts: map[string]bool{}, end: nominalEnd}
	poll := time.NewTicker(time.Duration(e.Config.PollSeconds) * time.Second)
	defer poll.Stop()
	var checkpoints, end <-chan time.Time
	var stopTimers func()
	defer func() {
		if stopTimers != nil {
			stopTimers()
		}

		s.live.stopAfterCaptureLoop()
	}()
	for {
		select {
		case <-ready:
			ready = nil
			checkpoints, end, stopTimers = checkpointTimers(e.Config.Capture)
			s.summary.Provisional.Enabled = checkpoints != nil
			e.emit(Event{Kind: "CAPTURE_READY", SessionID: s.summary.SessionID})
			isReady := true
			e.observe(Observation{SessionID: s.summary.SessionID, Phase: "CAPTURING", Ready: &isReady, Checkpoints: &s.summary.Provisional})
			e.startDiscovery(ctx, s, 1)
		case <-poll.C:
			if ready == nil {
				e.startDiscovery(ctx, s, 1)
			}
		case result := <-s.live.discovery:
			e.finishDiscovery(ctx, s, result, true)
		case <-checkpoints:
			e.requestCheckpoint(ctx, s)
		case <-end:
			checkpoints, end = nil, nil
			s.live.skipPending(&s.summary.Provisional)
			e.observeCheckpoints(s)
		case result := <-s.live.checkpoint:
			e.finishCheckpoint(ctx, s, result, true)
			if s.live.unsafe {
				s.summary.Interrupted = true
				e.cancelCapture(ctx, s, done)
				e.observeCapture(s, operationCompletion{})
				return
			}
		case result := <-done:
			s.recordCaptureCompletion(result)
			e.observeCapture(s, result)
			return
		case <-ctx.Done():
			s.summary.Interrupted = true
			s.live.cancel()
			e.cancelCapture(ctx, s, done)
			e.observeCapture(s, operationCompletion{})
			return
		}
	}
}

func (e Engine) startCapture(ctx context.Context, sid string) (<-chan struct{}, <-chan operationCompletion) {
	ready, done := make(chan struct{}), make(chan operationCompletion, 1)
	var once sync.Once
	go func() {
		r, err := e.Control.Execute(ctx, Request{ID: "capture-" + sid, Operation: StartCapture, Session: sid}, func(r Reply) {
			if r.State == "READY" {
				once.Do(func() { close(ready) })
			}
		})
		done <- operationCompletion{r, err}
	}()
	return ready, done
}

func checkpointTimers(config CaptureConfig) (<-chan time.Time, <-chan time.Time, func()) {
	interval := config.CheckpointInterval()
	if interval == 0 {
		return nil, nil, func() {}
	}
	// Poll the latest committed descriptor independently of publication cadence.
	// Otherwise equal timers can repeatedly query just before the fsync/ACK.
	// Empty queries launch no role; the helper separately caps evaluations at 24.
	ticker := time.NewTicker(5 * time.Second)
	end := time.NewTimer(time.Duration(config.DurationSeconds) * time.Second)
	return ticker.C, end.C, func() { ticker.Stop(); end.Stop() }
}

func (e Engine) cancelCapture(ctx context.Context, s *sessionState, done <-chan operationCompletion) {
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	_, _ = e.Control.Execute(stop, Request{Operation: Cancel, Session: s.summary.SessionID, Target: "capture-" + s.summary.SessionID}, nil)
	select {
	case result := <-done:
		s.summary.CaptureRef = result.reply.Reference
		s.summary.Provisional.Capture = result.reply.Checkpoints
	case <-stop.Done():
		s.summary.Codes = append(s.summary.Codes, "CAPTURE_CLEANUP_UNCONFIRMED")
	}
}

func (e Engine) startDiscovery(ctx context.Context, s *sessionState, page int) {
	if s.live.backgroundExhausted || s.live.discovery != nil || time.Now().Before(s.retryAt) || !time.Now().Before(s.live.end) {
		return
	}
	// Discovery can finish after capture's short observation window. Its
	// deadline must retain terminal-ACK capacity; finalization cancels/drains it.
	work, cancel := context.WithTimeout(ctx, 90*time.Second)
	done := make(chan operationCompletion, 1)
	s.live.discovery, s.live.stopDiscovery, s.live.page = done, cancel, page
	go func() {
		r, err := e.Control.Execute(work, Request{Operation: Discover, Session: s.summary.SessionID, Page: page}, nil)
		done <- operationCompletion{r, err}
	}()
}

func (e Engine) finishDiscovery(ctx context.Context, s *sessionState, result operationCompletion, more bool) {
	s.live.stopDiscovery()
	s.live.discovery = nil
	if !more && errors.Is(result.err, context.Canceled) {
		// Preserve a completed terminal response even when internal cancellation
		// raced its delivery. Failed/partial responses remain explicit failures.
		if result.reply.State == "" {
			return
		}
		if result.reply.State == "COMPLETED" {
			result.err = nil
		}
	}
	page := e.acceptDiscovery(s, s.live.page, result.reply, result.err)
	if more && page > 0 {
		e.startDiscovery(ctx, s, page)
	}
}

func (e Engine) requestCheckpoint(ctx context.Context, s *sessionState) {
	stats := &s.summary.Provisional
	if s.live.backgroundExhausted || !time.Now().Before(s.live.end) {
		return
	}
	defer e.observeCheckpoints(s)
	stats.Requested++
	if s.live.checkpoint != nil {
		if s.live.pending {
			stats.Coalesced++
		}
		s.live.pending = true
		return
	}
	e.startCheckpoint(ctx, s)
}

func (e Engine) startCheckpoint(ctx context.Context, s *sessionState) {
	if s.live.backgroundExhausted || s.live.unsafe || !time.Now().Before(s.live.end) {
		s.summary.Provisional.Skipped++
		return
	}
	// A real role cancellation may need the client's full 65s ACK reserve.
	// Short captures remain supported, but cannot safely promise early work.
	if time.Until(s.live.end) < 90*time.Second {
		s.summary.Provisional.Skipped++
		s.summary.Provisional.note("INSUFFICIENT_CHECKPOINT_DEADLINE")
		return
	}
	work, cancel := context.WithDeadline(ctx, checkpointDeadline(time.Now(), s.live.end))
	done := make(chan checkpointCompletion, 1)
	s.live.checkpoint, s.live.stopCheckpoint = done, cancel
	go func() { done <- e.evaluateCheckpoint(work, s.summary.SessionID) }()
}

func (e Engine) finishCheckpoint(ctx context.Context, s *sessionState, result checkpointCompletion, more bool) {
	defer e.observeCheckpoints(s)
	s.live.stopCheckpoint()
	s.live.checkpoint = nil
	e.acceptCheckpoint(s, result)
	if s.live.pending {
		s.live.pending = false
		if more {
			e.startCheckpoint(ctx, s)
		} else {
			s.summary.Provisional.Skipped++
		}
	}
}

func (a *sessionActivities) cancel() {
	if a.stopDiscovery != nil {
		a.stopDiscovery()
	}
	if a.stopCheckpoint != nil {
		a.stopCheckpoint()
	}
}

func (a *sessionActivities) skipPending(s *ProvisionalSummary) {
	if a.pending {
		a.pending = false
		s.Skipped++
	}
}

// func (e Engine) drainActivities(ctx context.Context, s *sessionState, deadline time.Time) bool {
// 	if s.live == nil {
// 		return true
// 	}
// 	s.live.cancel()
// 	s.live.skipPending(&s.summary.Provisional)
// 	if s.live.unsafe {
// 		return false
// 	}
// 	drain, cancel := context.WithDeadline(ctx, minTime(deadline, time.Now().Add(65*time.Second)))
// 	defer cancel()
// 	for s.live.discovery != nil || s.live.checkpoint != nil {
// 		select {
// 		case result := <-s.live.discovery:
// 			e.finishDiscovery(drain, s, result, false)
// 		case result := <-s.live.checkpoint:
// 			e.finishCheckpoint(drain, s, result, false)
// 		case <-drain.Done():
// 			s.summary.Codes = append(s.summary.Codes, "BACKGROUND_CLEANUP_UNCONFIRMED")
// 			return false
// 		}
// 	}
// 	return true
// }

func (e Engine) drainActivities(
	ctx context.Context,
	s *sessionState,
	deadline time.Time,
) bool {
	if s.live == nil {
		return true
	}

	if s.live.captureCompleted &&
		!s.summary.Interrupted &&
		!s.live.unsafe &&
		s.live.discovery != nil {

		waitUntil := minTime(
			time.Now().Add(5*time.Second),
			deadline.Add(-65*time.Second),
		)

		if time.Now().Before(waitUntil) {
			wait, stopWait := context.WithDeadline(ctx, waitUntil)

			select {
			case result := <-s.live.discovery:
				e.finishDiscovery(wait, s, result, false)
			case <-wait.Done():
				s.summary.DiscoveryIncomplete = true
			}

			stopWait()
		}
	}

	s.live.cancel()
	s.live.skipPending(&s.summary.Provisional)
	e.observeCheckpoints(s)

	if s.live.unsafe {
		return false
	}

	drain, cancel := context.WithDeadline(
		ctx,
		minTime(deadline, time.Now().Add(65*time.Second)),
	)
	defer cancel()

	for s.live.discovery != nil || s.live.checkpoint != nil {
		select {
		case result := <-s.live.discovery:
			e.finishDiscovery(drain, s, result, false)

		case result := <-s.live.checkpoint:
			e.finishCheckpoint(drain, s, result, false)

		case <-drain.Done():
			s.summary.Codes = append(
				s.summary.Codes,
				"BACKGROUND_CLEANUP_UNCONFIRMED",
			)
			return false
		}
	}

	return true
}
