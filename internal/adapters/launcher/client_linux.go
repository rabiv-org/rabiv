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
	conn    net.Conn
	writeMu sync.Mutex
	mu      sync.Mutex
	pending map[string]chan monitor.Reply
	done    chan struct{}
	once    sync.Once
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
	x := &Client{conn: c, pending: map[string]chan monitor.Reply{}, done: make(chan struct{})}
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

func (c *Client) send(q monitor.Request) error {
	if q.Validate() != nil {
		return monitor.ErrRequest
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.conn.SetWriteDeadline(time.Now().Add(5*time.Second)) != nil {
		_ = c.Close()
		return monitor.ErrControl
	}
	err := writeFrame(c.conn, monitor.MaxRequestBytes, q)
	if err != nil {
		_ = c.Close()
	}
	return err
}

func (c *Client) Execute(ctx context.Context, q monitor.Request, notify func(monitor.Reply)) (monitor.Reply, error) {
	if err := ctx.Err(); err != nil {
		return monitor.Reply{}, err
	}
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
	if err := c.send(q); err != nil {
		return monitor.Reply{}, err
	}
	r, err := c.wait(ctx, q, ch, notify)
	if err != nil && ctx.Err() != nil && q.Session != "" && q.Operation != monitor.Cancel && q.Operation != monitor.FinishSession {
		return c.cancelAndWait(q, ch, ctx.Err())
	}
	return r, err
}

// A cancel ACK means only that cancellation was requested. Keep this request
// registered until its terminal ACK so the next stage cannot race role cleanup
// or lose a committed partial reference. Unknown cleanup closes the connection.
func (c *Client) cancelAndWait(q monitor.Request, ch <-chan monitor.Reply, cause error) (monitor.Reply, error) {
	if err := c.send(monitor.Request{Version: monitor.ControlVersion, ID: "r" + strings.ToLower(rand.Text()), Operation: monitor.Cancel, Session: q.Session, Target: q.ID}); err != nil {
		return monitor.Reply{}, errors.Join(cause, err)
	}
	cleanup, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r, err := c.wait(cleanup, q, ch, nil)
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
