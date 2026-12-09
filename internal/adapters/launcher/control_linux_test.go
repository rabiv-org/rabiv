package launcher

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"golang.org/x/sys/unix"
)

type execution func(context.Context, monitor.Request, func(monitor.Reply)) monitor.Reply

func (e execution) Execute(c context.Context, q monitor.Request, n func(monitor.Reply)) monitor.Reply {
	return e(c, q, n)
}

func TestFramingRejectsPrivilegeFieldsAndMalformedInput(t *testing.T) {
	for _, field := range []string{`"uid":0`, `"argv":["/bin/sh"]`, `"unit_properties":[]`, `"path":"/etc/shadow"`, `"env":{}`, `"operation":"discover"`, `"host_pid_namespace":{"inum":42,"host_id":"host","boot_id":"boot","capture_id":"capture-s"}`} {
		raw := []byte(`{"version":"launcher/v1","id":"r","operation":"start_capture","session":"s",` + field + `}`)
		var b bytes.Buffer
		_ = binary.Write(&b, binary.BigEndian, uint32(len(raw)))
		b.Write(raw)
		var q monitor.Request
		if err := readFrame(&b, monitor.MaxRequestBytes, &q); err == nil {
			t.Fatalf("accepted privilege field: %s", field)
		}
	}
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint32(monitor.MaxRequestBytes+1))
	var q monitor.Request
	if err := readFrame(&b, monitor.MaxRequestBytes, &q); !errors.Is(err, monitor.ErrRequest) {
		t.Fatalf("oversize header: %v", err)
	}
}

func TestPrincipalAuthorizationIsNotSharedGroupAuthorization(t *testing.T) {
	for _, tc := range []struct {
		uid, gid uint32
		want     bool
	}{{1101, 1201, true}, {1102, 1201, false}, {1101, 1202, false}, {0, 0, true}} {
		if got := authorized(&unix.Ucred{Uid: tc.uid, Gid: tc.gid}, 1101, 1201); got != tc.want {
			t.Fatalf("peer %d:%d: got %v", tc.uid, tc.gid, got)
		}
	}
}

func TestSessionRejectionKeepsControlReplyBinding(t *testing.T) {
	for _, tc := range []struct {
		name, session           string
		opened, finished, fatal bool
	}{
		{"foreign", "foreign", true, false, false},
		{"not_opened", "session", false, false, false},
		{"finished", "session", true, true, false},
		{"fatal", "session", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			a, b := net.Pipe()
			defer func() { _ = a.Close() }()
			d := &Dispatcher{opened: tc.opened, finished: tc.finished, fatal: tc.fatal, layout: Layout{ID: "session"}}
			serverDone := make(chan error, 1)
			go func() { serverDone <- serve(ctx, a, false, 10, 2, d) }()
			c := newClient(b)
			defer func() { _ = c.Close() }()
			q := monitor.Request{ID: "reject", Operation: monitor.Assess, Session: tc.session, Job: "foreign"}
			r, err := c.Execute(ctx, q, nil)
			if err != nil || r.ID != q.ID || r.Session != q.Session || r.State != "FAILED" || r.Code != "INVALID_SESSION" {
				t.Fatalf("session rejection lost its reply binding: reply=%+v error=%v", r, err)
			}
			if r.Reference != nil || r.ReportChannel != "" || r.SummaryChannel != "" || len(r.Jobs) != 0 {
				t.Fatal("session rejection exposed authorized results")
			}
			if tc.name == "foreign" {
				r, err = c.Execute(ctx, monitor.Request{Operation: monitor.FinishSession, Session: "session"}, nil)
				if err != nil || r.Session != "session" || r.State != "COMPLETED" {
					t.Fatalf("foreign rejection disrupted the owned session: reply=%+v error=%v", r, err)
				}
			}
			_ = c.Close()
			if err = <-serverDone; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestControlClientRejectsUnboundTerminalReply(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, session := range []string{"", "foreign"} {
		c := &Client{done: make(chan struct{})}
		replies := make(chan monitor.Reply, 1)
		replies <- monitor.Reply{Session: session, State: "FAILED", Code: "INVALID_SESSION"}
		_, err := c.wait(ctx, monitor.Request{Session: "session"}, replies, nil)
		if !errors.Is(err, monitor.ErrControl) {
			t.Fatalf("accepted unbound reply session %q: %v", session, err)
		}
	}
}

func TestLongRunningOperationDoesNotBlockCancellation(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	started := make(chan struct{})
	finished := make(chan struct{})
	e := execution(func(ctx context.Context, q monitor.Request, notify func(monitor.Reply)) monitor.Reply {
		if q.Operation != monitor.StartCapture {
			t.Error("unexpected backend operation")
		}
		close(started)
		notify(monitor.Reply{})
		<-ctx.Done()
		close(finished)
		return monitor.Reply{Session: q.Session, State: "PARTIAL", Code: "CANCELED"}
	})
	serverDone := make(chan error, 1)
	go func() { serverDone <- serve(ctx, a, false, 20, 1, e) }()
	c := newClient(b)
	defer func() { _ = c.Close() }()
	result := make(chan monitor.Reply, 1)
	go func() {
		r, err := c.Execute(ctx, monitor.Request{ID: "capture", Operation: monitor.StartCapture, Session: "session"}, nil)
		if err != nil {
			t.Error(err)
		}
		result <- r
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("operation did not start")
	}
	wrong, err := c.Execute(ctx, monitor.Request{Operation: monitor.Cancel, Session: "foreign", Target: "capture"}, nil)
	if err != nil || wrong.Code != "UNKNOWN_OPERATION" {
		t.Fatalf("foreign cancellation: %+v %v", wrong, err)
	}
	select {
	case <-finished:
		t.Fatal("foreign session canceled operation")
	default:
	}
	busy, err := c.Execute(ctx, monitor.Request{Operation: monitor.Discover, Session: "session", Page: 1}, nil)
	if err != nil || busy.Code != "BUSY" {
		t.Fatalf("inflight limit: %+v %v", busy, err)
	}
	r, err := c.Execute(ctx, monitor.Request{Operation: monitor.Cancel, Session: "session", Target: "capture"}, nil)
	if err != nil || r.State != "COMPLETED" {
		t.Fatalf("cancel: %+v %v", r, err)
	}
	select {
	case r := <-result:
		if r.Code != "CANCELED" {
			t.Fatal(r)
		}
	case <-ctx.Done():
		t.Fatal("cancel blocked behind capture")
	}
	_ = c.Close()
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestCanceledRequestWaitsForTerminalACKBeforeReusingJob(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	started, cleaning, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	e := execution(func(op context.Context, q monitor.Request, _ func(monitor.Reply)) monitor.Reply {
		close(started)
		<-op.Done()
		close(cleaning)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return monitor.Reply{Session: q.Session, State: "PARTIAL", Reference: &artifact.ObjectReference{ID: "partial", Digest: acquire.Hash(nil)}}
	})
	serverDone := make(chan error, 1)
	go func() { serverDone <- serve(ctx, a, false, 10, 1, e) }()
	c := newClient(b)
	defer func() { _ = c.Close() }()
	op, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct {
		r   monitor.Reply
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		r, err := c.Execute(op, monitor.Request{Operation: monitor.ProcessArtifacts, Session: "session", Job: "job"}, nil)
		done <- outcome{r, err}
	}()
	<-started
	cancel()
	<-cleaning
	select {
	case <-done:
		t.Fatal("request returned before its role released job ownership")
	case <-time.After(20 * time.Millisecond):
	}
	releaseOnce.Do(func() { close(release) })
	result := <-done
	if !errors.Is(result.err, context.Canceled) || result.r.Reference == nil || result.r.Reference.ID != "partial" {
		t.Fatalf("lost terminal ACK/cancellation: %+v %v", result.r, result.err)
	}
	_ = c.Close()
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestCancellationDoesNotTreatConnectionLossAsCompletedCleanup(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	c := newClient(b)
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		var q monitor.Request
		if readFrame(a, monitor.MaxRequestBytes, &q) != nil {
			return
		}
		cancel()
		if readFrame(a, monitor.MaxRequestBytes, &q) != nil {
			return
		}
		_ = a.Close() // No terminal operation ACK was received.
	}()
	r, err := c.Execute(ctx, monitor.Request{Operation: monitor.FetchJob, Session: "s", Job: "j"}, nil)
	if err == nil || r.State == "COMPLETED" || r.Reference != nil {
		t.Fatalf("lost connection became cleanup proof: %+v %v", r, err)
	}
	<-peerDone
}

func TestAdminConnectionCannotStartSessionOrSubmitCandidateOnController(t *testing.T) {
	for _, admin := range []bool{true, false} {
		t.Run(map[bool]string{true: "admin_session", false: "controller_candidate"}[admin], func(t *testing.T) {
			ctx, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			a, b := net.Pipe()
			defer func() { _ = a.Close() }()
			defer func() { _ = b.Close() }()
			done := make(chan error, 1)
			go func() {
				done <- serve(ctx, a, admin, 4, 1, execution(func(context.Context, monitor.Request, func(monitor.Reply)) monitor.Reply {
					t.Error("unauthorized execution")
					return monitor.Reply{}
				}))
			}()
			q := monitor.Request{Version: monitor.ControlVersion, ID: "r", Operation: monitor.AuthCheck, Candidate: "candidate"}
			if admin {
				q = monitor.Request{Version: monitor.ControlVersion, ID: "r", Operation: monitor.StartCapture, Session: "session"}
			}
			if err := writeFrame(b, monitor.MaxRequestBytes, q); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, monitor.ErrRequest) {
				t.Fatalf("authorization result: %v", err)
			}
		})
	}
}

func TestClosedReplyRoundTrip(t *testing.T) {
	var b bytes.Buffer
	want := monitor.Reply{Version: monitor.ControlVersion, ID: "r", State: "FAILED", Code: "INPUT_UNAVAILABLE"}
	if err := writeFrame(&b, monitor.MaxReplyBytes, want); err != nil {
		t.Fatal(err)
	}
	var got monitor.Reply
	if err := readFrame(&b, monitor.MaxReplyBytes, &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("roundtrip: %+v %v", got, err)
	}
	if err := writeFrame(&b, 4, strings.Repeat("x", 5)); !errors.Is(err, monitor.ErrRequest) {
		t.Fatal(err)
	}
}
