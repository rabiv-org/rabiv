package launcher

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/monitor"
)

type Client struct {
	conn      net.Conn
	writeGate chan struct{}
	mu        sync.Mutex
	pending   map[string]chan monitor.Reply
	done      chan struct{}
	once      sync.Once
}

func Dial(ctx context.Context, path string) (*Client, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, monitor.ErrControl
	}
	c, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, monitor.ErrControl
	}
	p, err := peer(c)
	if err != nil || p.Uid != 0 {
		_ = conn.Close()
		return nil, ErrUnauthorized
	}
	return newClient(conn), nil
}

func newClient(c net.Conn) *Client {
	x := &Client{conn: c, writeGate: make(chan struct{}, 1), pending: map[string]chan monitor.Reply{}, done: make(chan struct{})}
	go x.read()
	return x
}

func (c *Client) Close() error {
	c.once.Do(func() { _ = c.conn.Close(); close(c.done) })
	return nil
}

func (c *Client) read() {
	defer func() { _ = c.Close() }()
	for {
		var r monitor.Reply
		if readFrame(c.conn, monitor.MaxReplyBytes, &r) != nil || r.Version != monitor.ControlVersion {
			return
		}
		c.mu.Lock()
		ch := c.pending[r.ID]
		c.mu.Unlock()
		if ch == nil {
			continue
		}
		select {
		case ch <- r:
		default:
			return
		}
	}
}

func (c *Client) send(ctx context.Context, q monitor.Request) error {
	if q.Validate() != nil {
		return monitor.ErrRequest
	}
	select {
	case c.writeGate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return monitor.ErrControl
	}
	defer func() { <-c.writeGate }()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	deadline := time.Now().Add(5 * time.Second)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if c.conn.SetWriteDeadline(deadline) != nil {
		_ = c.Close()
		return monitor.ErrControl
	}
	interrupted := make(chan struct{})
	unblock := context.AfterFunc(ctx, func() {
		_ = c.conn.SetWriteDeadline(time.Now())
		close(interrupted)
	})
	// A late cancellation callback must not shorten the next writer's deadline.
	defer func() {
		if !unblock() {
			<-interrupted
		}
	}()
	err := writeFrame(c.conn, monitor.MaxRequestBytes, q)
	if err != nil {
		_ = c.Close()
		return errors.Join(err, ctx.Err())
	}
	return nil
}

func (c *Client) Execute(ctx context.Context, q monitor.Request, notify func(monitor.Reply)) (monitor.Reply, error) {
	if err := ctx.Err(); err != nil {
		return monitor.Reply{}, err
	}
	work, cancel := operationWorkContext(ctx, q.Operation)
	defer cancel()
	if q.ID == "" {
		q.ID = "r" + strings.ToLower(rand.Text())
	}
	q.Version = monitor.ControlVersion
	ch := make(chan monitor.Reply, 4)
	c.mu.Lock()
	if _, exists := c.pending[q.ID]; exists || len(c.pending) >= 32 {
		c.mu.Unlock()
		return monitor.Reply{}, monitor.ErrControl
	}
	c.pending[q.ID] = ch
	c.mu.Unlock()
	defer func() { c.mu.Lock(); delete(c.pending, q.ID); c.mu.Unlock() }()
	if err := c.send(work, q); err != nil {
		return monitor.Reply{}, err
	}
	r, err := c.wait(work, q, ch, notify)
	if err != nil && work.Err() != nil && q.Session != "" && q.Operation != monitor.Cancel && q.Operation != monitor.FinishSession {
		return c.cancelAndWait(ctx, q, ch, work.Err())
	}
	return r, err
}

// An operation deadline covers work, cancellation delivery and terminal ACK.
// Reserve up to 5s + 60s for the latter, scaled for short best-effort budgets.
func operationWorkContext(ctx context.Context, op monitor.Operation) (context.Context, context.CancelFunc) {
	end, ok := ctx.Deadline()
	if !ok || op == monitor.OpenSession || op == monitor.AuthCheck || op == monitor.Cancel || op == monitor.FinishSession {
		return ctx, func() {}
	}
	left := time.Until(end)
	reserve := min(65*time.Second, max(time.Duration(0), left-left/5))
	return context.WithDeadline(ctx, end.Add(-reserve))
}

// A cancel ACK means only that cancellation was requested. Keep this request
// registered until its terminal ACK so the next stage cannot race role cleanup
// or lose a committed partial reference. Unknown cleanup closes the connection.
func (c *Client) cancelAndWait(parent context.Context, q monitor.Request, ch <-chan monitor.Reply, cause error) (monitor.Reply, error) {
	end := time.Now().Add(65 * time.Second)
	if deadline, ok := parent.Deadline(); ok && deadline.Before(end) {
		end = deadline
	}
	cleanup, cancel := context.WithDeadline(context.WithoutCancel(parent), end)
	defer cancel()
	if err := c.send(cleanup, monitor.Request{Version: monitor.ControlVersion, ID: "r" + strings.ToLower(rand.Text()), Operation: monitor.Cancel, Session: q.Session, Target: q.ID}); err != nil {
		_ = c.Close()
		return monitor.Reply{}, errors.Join(cause, ErrCleanup, err)
	}
	ack, stop := context.WithTimeout(cleanup, 60*time.Second)
	defer stop()
	r, err := c.wait(ack, q, ch, nil)
	if err != nil {
		_ = c.Close()
		return r, errors.Join(cause, ErrCleanup, err)
	}
	return r, cause
}

func (c *Client) wait(ctx context.Context, q monitor.Request, ch <-chan monitor.Reply, notify func(monitor.Reply)) (monitor.Reply, error) {
	for {
		select {
		case r := <-ch:
			if q.Session != "" && r.Session != q.Session {
				return monitor.Reply{}, monitor.ErrControl
			}
			switch r.State {
			case "READY":
				if notify != nil {
					notify(r)
				}
			case "COMPLETED", "FAILED", "PARTIAL":
				return r, nil
			default:
				return monitor.Reply{}, monitor.ErrControl
			}
		case <-ctx.Done():
			return monitor.Reply{}, ctx.Err()
		case <-c.done:
			return monitor.Reply{}, monitor.ErrControl
		}
	}
}
