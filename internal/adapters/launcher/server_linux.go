package launcher

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"golang.org/x/sys/unix"
)

var ErrUnauthorized = errors.New("unauthorized launcher principal")
var ErrCleanup = errors.New("launcher cleanup unconfirmed")

// Executor is the helper's fixed operation dispatcher, not a command runner.
type Executor interface {
	Execute(context.Context, monitor.Request, func(monitor.Reply)) monitor.Reply
}

func peer(c *net.UnixConn) (*unix.Ucred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, ErrUnauthorized
	}
	var cred *unix.Ucred
	var sockErr error
	if err = raw.Control(func(fd uintptr) { cred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil || sockErr != nil || cred == nil {
		return nil, ErrUnauthorized
	}
	return cred, nil
}

func authorized(p *unix.Ucred, uid, gid int) bool {
	return uid > 0 && gid > 0 && (p.Uid == uint32(uid) && p.Gid == uint32(gid) || p.Uid == 0)
}

// Serve authenticates the actual connected peer before reading any request.
// Root connections can perform only auth_check, never open monitoring sessions.
func Serve(ctx context.Context, c *net.UnixConn, uid, gid, maxOperations, maxInflight int, e Executor) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return ErrUnauthorized
	}
	p, err := peer(c)
	if err != nil || !authorized(p, uid, gid) {
		return ErrUnauthorized
	}
	return serve(ctx, c, p.Uid == 0, maxOperations, maxInflight, e)
}

type serving struct {
	conn     net.Conn
	executor Executor
	admin    bool
	writeMu  sync.Mutex
	mu       sync.Mutex
	pending  map[string]pendingOperation
	seen     map[string]bool
	workers  sync.WaitGroup
	slots    chan struct{}
}

type pendingOperation struct {
	session string
	cancel  context.CancelFunc
}

func serve(ctx context.Context, c net.Conn, admin bool, maxOperations, maxInflight int, e Executor) error {
	if maxOperations <= 0 || maxOperations > 32768 || maxInflight <= 0 || maxInflight > 32 {
		return monitor.ErrRequest
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &serving{conn: c, executor: e, admin: admin, pending: map[string]pendingOperation{}, seen: map[string]bool{}, slots: make(chan struct{}, maxInflight)}
	unblock := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer unblock()
	err := s.read(ctx, maxOperations)
	cancel()
	_ = c.Close()
	done := make(chan struct{})
	go func() { s.workers.Wait(); close(done) }()
	select {
	case <-done:
		return err
	case <-time.After(60 * time.Second):
		return ErrCleanup
	}
}

func (s *serving) read(ctx context.Context, maxOperations int) error {
	for used := range maxOperations {
		var q monitor.Request
		if err := readFrame(s.conn, monitor.MaxRequestBytes, &q); err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return monitor.ErrRequest
		}
		if q.Validate() != nil || s.seen[q.ID] || s.admin && q.Operation != monitor.AuthCheck || !s.admin && q.Candidate != "" {
			return monitor.ErrRequest
		}
		s.seen[q.ID] = true
		if admission, ok := s.executor.(interface {
			AdmitBackground(monitor.Operation, int) bool
		}); ok && !admission.AdmitBackground(q.Operation, maxOperations-used-1) {
			s.reply(monitor.Reply{ID: q.ID, Session: q.Session, State: "FAILED", Code: "RESOURCE_EXHAUSTED"})
			continue
		}
		if q.Operation == monitor.Cancel {
			s.cancel(q)
			continue
		}
		select {
		case s.slots <- struct{}{}:
			s.start(ctx, q)
		default:
			s.reply(monitor.Reply{ID: q.ID, Session: q.Session, State: "FAILED", Code: "BUSY"})
		}
	}
	return monitor.ErrRequest
}

func (s *serving) cancel(q monitor.Request) {
	s.mu.Lock()
	p, found := s.pending[q.Target]
	matched := found && p.session == q.Session
	if matched {
		p.cancel()
	}
	s.mu.Unlock()
	r := monitor.Reply{ID: q.ID, Session: q.Session, State: "COMPLETED"}
	if !matched {
		r.State = "FAILED"
		r.Code = "UNKNOWN_OPERATION"
	}
	s.reply(r)
}

func (s *serving) start(ctx context.Context, q monitor.Request) {
	op, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.pending[q.ID] = pendingOperation{session: q.Session, cancel: cancel}
	s.mu.Unlock()
	s.workers.Go(func() {
		defer func() { cancel(); s.mu.Lock(); delete(s.pending, q.ID); s.mu.Unlock(); <-s.slots }()
		r := s.executor.Execute(op, q, func(r monitor.Reply) { r.ID = q.ID; r.Session = q.Session; r.State = "READY"; s.reply(r) })
		r.ID = q.ID
		s.reply(r)
	})
}

func (s *serving) reply(r monitor.Reply) {
	r.Version = monitor.ControlVersion
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.conn.SetWriteDeadline(time.Now().Add(5*time.Second)) != nil || writeFrame(s.conn, monitor.MaxReplyBytes, r) != nil {
		_ = s.conn.Close()
	}
}
