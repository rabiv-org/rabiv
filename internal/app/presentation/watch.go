package presentation

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

var ErrNoSession = errors.New("no active monitoring session; use rabiv report list")

var errSnapshotPending = errors.New("current invocation snapshot not yet published")

type ServiceState struct {
	LoadState, ActiveState, SubState, InvocationID, ControlGroup, BootID string
	MainPID                                                              int
}

func (s ServiceState) Running() bool {
	return s.LoadState == "loaded" && oneOf(s.ActiveState, "active", "activating", "deactivating") && s.MainPID > 0 && ValidInvocation(s.InvocationID) && s.ControlGroup != ""
}

type ServiceReader interface {
	Query(context.Context) (ServiceState, error)
}
type SnapshotReader interface {
	Read(context.Context) (Snapshot, error)
}
type SummaryReader interface {
	Summary(context.Context, string, *artifact.ObjectReference) (SummaryRecord, error)
}

type Update struct {
	Snapshot      *Snapshot
	Summary       *SummaryRecord
	State, Notice string
	Remaining     time.Duration
	LastUpdateAge *time.Duration
	Deadline      time.Time
	Changed, Done bool
	Err           error
}

// Watcher pins one service invocation and session. All state is owned by its
// polling loop; it has no control, write, journal, or acquisition port.
type Watcher struct {
	Service                                              ServiceReader
	Reader                                               SnapshotReader
	Reports                                              SummaryReader
	Now                                                  func() time.Time
	started, recoverUntil, lastReceived, nominalDeadline time.Time
	identity                                             Identity
	last                                                 *Snapshot
	clockNotice                                          bool
}

func (w *Watcher) Step(ctx context.Context) Update {
	now := w.now()
	if w.started.IsZero() {
		w.started = now
	}
	if ctx.Err() != nil {
		return Update{Done: true, Err: ctx.Err()}
	}
	unit, err := w.Service.Query(ctx)
	if err != nil {
		return w.recover(ctx, now, ErrUnavailable)
	}
	if update, stop := w.serviceGate(ctx, unit, now); stop {
		return update
	}
	frame, readErr := w.readFrame(ctx, unit)
	now = w.now()
	if readErr != nil {
		if w.identity.SessionID == "" && (errors.Is(readErr, ErrMissing) || errors.Is(readErr, errSnapshotPending)) {
			return w.starting(now)
		}
		return w.recover(ctx, now, readErr)
	}
	changed := w.last == nil || *frame.Sequence != *w.last.Sequence
	if err := w.accept(frame, now); err != nil {
		return w.recover(ctx, now, err)
	}
	if frame.Phase == "TERMINAL" || !unit.Running() {
		return w.recover(ctx, now, ErrUnavailable)
	}
	if now.Sub(w.lastReceived) >= 10*time.Second {
		return w.recover(ctx, now, ErrUnavailable)
	}
	w.recoverUntil = time.Time{}
	u := Update{Snapshot: w.last, State: "live", Remaining: max(0, w.nominalDeadline.Sub(now)), Deadline: w.nominalDeadline, Changed: changed}
	if w.clockNotice {
		u.Notice = "System clock changed; countdown remains an estimate"
	}
	return u
}

func (w *Watcher) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *Watcher) serviceGate(ctx context.Context, unit ServiceState, now time.Time) (Update, bool) {
	if unit.LoadState != "loaded" {
		return w.recover(ctx, now, ErrUnavailable), true
	}
	if w.identity.InvocationID != "" && (unit.BootID != w.identity.BootID || unit.InvocationID != "" && unit.InvocationID != w.identity.InvocationID) {
		return w.recover(ctx, now, ErrUnavailable), true
	}
	if !unit.Running() && w.identity.SessionID == "" {
		if unit.ActiveState == "activating" {
			return w.starting(now), true
		}
		if unit.ActiveState == "inactive" && unit.MainPID == 0 {
			return Update{State: "idle", Done: true, Err: ErrNoSession}, true
		}
		return Update{State: "unavailable", Done: true, Err: ErrUnavailable}, true
	}
	if w.identity.InvocationID == "" && unit.Running() {
		w.identity = Identity{InvocationID: unit.InvocationID, BootID: unit.BootID}
	}
	return Update{}, false
}

func (w *Watcher) readFrame(ctx context.Context, unit ServiceState) (Snapshot, error) {
	frame, err := w.Reader.Read(ctx)
	if err != nil {
		return frame, err
	}
	if frame.Validate() != nil || frame.Origin != "published" {
		return frame, ErrInvalid
	}
	if frame.InvocationID != w.identity.InvocationID || frame.BootID != w.identity.BootID {
		if w.identity.SessionID == "" {
			return frame, errSnapshotPending
		}
		return frame, ErrInvalid
	}
	if w.identity.SessionID != "" {
		if frame.SessionID != w.identity.SessionID {
			return frame, ErrInvalid
		}
		return frame, nil
	}
	after, err := w.Service.Query(ctx)
	if err != nil || !after.Running() || after.InvocationID != unit.InvocationID || after.BootID != unit.BootID || after.MainPID != unit.MainPID || after.ControlGroup != unit.ControlGroup {
		return frame, ErrUnavailable
	}
	w.identity.SessionID = frame.SessionID
	return frame, nil
}

func (w *Watcher) starting(now time.Time) Update {
	if now.Sub(w.started) >= 30*time.Second {
		return Update{State: "unavailable", Done: true, Err: ErrUnavailable}
	}
	return Update{State: "starting"}
}

func (w *Watcher) accept(s Snapshot, now time.Time) error {
	if s.UpdatedAt.After(now.Add(2 * time.Second)) {
		return ErrInvalid
	}
	if w.last != nil {
		if *s.Sequence < *w.last.Sequence || *s.Sequence == *w.last.Sequence && !reflect.DeepEqual(s, *w.last) {
			return ErrInvalid
		}
		if *s.Sequence == *w.last.Sequence {
			return nil
		}
		if s.UpdatedAt.Before(*w.last.UpdatedAt) {
			w.clockNotice = true
		}
		if !sameTiming(w.last.Capture, s.Capture) {
			return ErrInvalid
		}
	} else if now.Sub(*s.UpdatedAt) >= 10*time.Second {
		return ErrUnavailable
	}
	if w.nominalDeadline.IsZero() && s.Capture != nil {
		w.nominalDeadline = now.Add(s.CaptureRemaining(now))
	}
	w.lastReceived = now
	w.last = &s
	return nil
}

func sameTiming(a, b *Capture) bool {
	if a == nil {
		return true
	}
	return b != nil && a.NominalStart.Equal(*b.NominalStart) && a.NominalEnd.Equal(*b.NominalEnd) && *a.DurationSeconds == *b.DurationSeconds
}

func (w *Watcher) recover(ctx context.Context, now time.Time, cause error) Update {
	if w.identity.SessionID == "" {
		return Update{State: "unavailable", Done: true, Err: cause}
	}
	if w.recoverUntil.IsZero() {
		w.recoverUntil = now.Add(15 * time.Second)
	}
	var expected *artifact.ObjectReference
	if w.last != nil && w.last.Terminal != nil {
		expected = w.last.Terminal.SummaryRef
	}
	r, err := w.Reports.Summary(ctx, w.identity.SessionID, expected)
	if err == nil {
		if r.Value.SessionID != w.identity.SessionID {
			return Update{State: "unavailable", Done: true, Err: ErrInvalid}
		}
		s := Recovered(r.Value, w.identity, expected)
		return Update{State: "terminal", Done: true, Snapshot: &s, Summary: &r, Changed: true}
	}
	if errors.Is(err, ErrInvalid) || errors.Is(err, ErrPermission) || !now.Before(w.recoverUntil) {
		return Update{State: "unavailable", Done: true, Err: err}
	}
	u := Update{State: "stale", Notice: "Waiting for this session's committed summary."}
	if w.last != nil {
		age := max(0, now.Sub(w.lastReceived))
		u.LastUpdateAge = &age
	}
	return u
}
