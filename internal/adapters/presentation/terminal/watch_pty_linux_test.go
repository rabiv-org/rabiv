package terminal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"golang.org/x/sys/unix"
)

// A real PTY exercises Bubble Tea's file-interface detection, raw mode, resize
// and reply drainage. The peer answers only the queries this inline view uses.
type watchPTY struct {
	master, slave *os.File
	writer        io.Writer
	before        unix.Termios
	output        bytes.Buffer
	queries       map[string]int
	held          string
	delayReplies  bool
	released      bool
	modeStatus    int
}

func newWatchPTY(t *testing.T) *watchPTY {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal("PTY unavailable", err)
	}
	master := os.NewFile(uintptr(fd), "pty-master")
	t.Cleanup(func() { _ = master.Close() })
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	number, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = slave.Close() })
	before, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	p := &watchPTY{master: master, slave: slave, writer: slave, before: *before, queries: map[string]int{}}
	p.resize(t, 80, 40)
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("TEA_TRACE", "")
	return p
}

func (p *watchPTY) resize(t *testing.T, columns, rows uint16) {
	t.Helper()
	if err := unix.IoctlSetWinsize(int(p.slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: columns, Row: rows}); err != nil {
		t.Fatal(err)
	}
}

func (p *watchPTY) send(t *testing.T, value string) {
	t.Helper()
	if n, err := unix.Write(int(p.master.Fd()), []byte(value)); err != nil || n != len(value) {
		t.Fatalf("PTY input: %d/%d %v", n, len(value), err)
	}
}

func (p *watchPTY) pump(t *testing.T) {
	t.Helper()
	fds := []unix.PollFd{{Fd: int32(p.master.Fd()), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 20)
	if errors.Is(err, unix.EINTR) || n == 0 {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	var b [8192]byte
	n, err = unix.Read(int(p.master.Fd()), b[:])
	if errors.Is(err, unix.EAGAIN) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if p.output.Len()+n > 256<<10 {
		t.Fatal("PTY output exceeded test budget")
	}
	p.output.Write(b[:n])
	output := p.output.String()
	for _, q := range []struct{ request, reply string }{
		{ansi.RequestModeSynchronizedOutput, fmt.Sprintf("\x1b[?2026;%d$y", p.modeStatus)},
		{ansi.RequestModeUnicodeCore, fmt.Sprintf("\x1b[?2027;%d$y", p.modeStatus)},
		{ansi.RequestBackgroundColor, "\x1b]11;rgb:0000/0000/0000\x1b\\"},
		{ansi.RequestKittyKeyboard, "\x1b[?0u"},
	} {
		count := strings.Count(output, q.request)
		for p.queries[q.request] < count {
			p.queries[q.request]++
			if p.delayReplies && !p.released {
				p.held += q.reply
			} else {
				p.send(t, q.reply)
			}
		}
	}
	if strings.Contains(output, ansi.SetModeTextCursorEnable) {
		p.released = true
	}
	if p.released && p.held != "" {
		p.send(t, p.held)
		p.held = ""
	}
	// A DA1 reply must follow all preceding query replies, just like a real
	// terminal. This is the library's bounded shutdown-drain barrier.
	count := strings.Count(output, ansi.RequestPrimaryDeviceAttributes)
	for p.queries[ansi.RequestPrimaryDeviceAttributes] < count {
		p.queries[ansi.RequestPrimaryDeviceAttributes]++
		p.send(t, "\x1b[?1;2c")
	}
}

func (p *watchPTY) until(t *testing.T, condition func() bool) {
	t.Helper()
	end := time.Now().Add(3 * time.Second)
	for !condition() && time.Now().Before(end) {
		p.pump(t)
	}
	if !condition() {
		t.Fatalf("PTY condition not reached; output=%q", p.output.String())
	}
}

func (p *watchPTY) restored(t *testing.T) {
	t.Helper()
	after, err := unix.IoctlGetTermios(int(p.slave.Fd()), unix.TCGETS)
	if err != nil || !reflect.DeepEqual(*after, p.before) {
		t.Fatalf("terminal state not restored: %v before=%+v after=%+v", err, p.before, after)
	}
	// Canonical input can hide incomplete query replies from TIOCINQ. Read
	// noncanonically after checking restoration to detect any shell-bound bytes.
	raw := *after
	raw.Lflag &^= unix.ICANON | unix.ECHO
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 0, 0
	if err := unix.IoctlSetTermios(int(p.slave.Fd()), unix.TCSETS, &raw); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.IoctlSetTermios(int(p.slave.Fd()), unix.TCSETS, after) }()
	var b [512]byte
	n, err := unix.Read(int(p.slave.Fd()), b[:])
	if err != nil || n != 0 {
		t.Fatalf("terminal responses leaked to next reader: %q %v", b[:max(0, n)], err)
	}
}

type ptySource struct {
	staleSource
	idle bool
	gate <-chan struct{}
}

func (s ptySource) Query(ctx context.Context) (presentation.ServiceState, error) {
	if s.gate != nil {
		select {
		case <-s.gate:
		case <-ctx.Done():
			return presentation.ServiceState{}, ctx.Err()
		}
	}
	state, err := s.staleSource.Query(ctx)
	if s.idle {
		state.ActiveState, state.MainPID = "inactive", 0
	}
	return state, err
}

func ptyWatcher(source ptySource) *presentation.Watcher {
	return &presentation.Watcher{Service: source, Reader: source, Reports: source}
}

func ptySourceFixture() ptySource {
	s := liveFixture()
	at := time.Now().UTC()
	end := at.Add(180 * time.Second)
	sequence := uint64(1)
	s.Identity = presentation.Identity{SessionID: "session", InvocationID: strings.Repeat("a", 32), BootID: "boot"}
	s.Origin, s.Sequence, s.UpdatedAt = "published", &sequence, &at
	s.Capture.NominalStart, s.Capture.NominalEnd = &at, &end
	return ptySource{staleSource: staleSource{snapshot: s}}
}

type ptyRun struct {
	done        chan struct{}
	err         error
	diagnostics bytes.Buffer
	cancel      context.CancelFunc
}

func startPTYWatch(t *testing.T, p *watchPTY, source ptySource, colored bool) *ptyRun {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	run := &ptyRun{done: make(chan struct{}), cancel: cancel}
	profile := colorprofile.ASCII
	if colored {
		profile = colorprofile.TrueColor
	}
	go func() {
		defer close(run.done)
		run.err = Watch(ctx, ptyWatcher(source), p.writer, &run.diagnostics, Renderer{Color: colored, Width: 80, Height: 40}, true, false, p.slave, profile)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-run.done:
		case <-time.After(2 * time.Second):
			t.Error("PTY watch did not stop")
		}
	})
	return run
}

func (r *ptyRun) finished() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

func TestPTYWatchRendersResizesAndDetaches(t *testing.T) {
	for _, tc := range []struct {
		colored bool
		mode    int
	}{{true, 0}, {false, 0}, {true, 2}, {false, 2}} {
		t.Run(fmt.Sprintf("color=%t/mode=%d", tc.colored, tc.mode), func(t *testing.T) {
			p := newWatchPTY(t)
			p.modeStatus = tc.mode
			run := startPTYWatch(t, p, ptySourceFixture(), tc.colored)
			p.until(t, func() bool { return strings.Contains(p.output.String(), "Estimated time remaining") })
			if run.finished() || !strings.Contains(p.output.String(), "normal") {
				t.Fatal("active capture not rendered before exit")
			}
			p.resize(t, 32, 24)
			if err := syscall.Kill(os.Getpid(), syscall.SIGWINCH); err != nil {
				t.Fatal(err)
			}
			p.until(t, func() bool {
				view := strings.ReplaceAll(ansi.Strip(p.output.String()), "\r\n", "\n")
				return strings.Contains(view, "21\nnormal") || strings.Contains(view, "21\n  normal")
			})
			p.send(t, "\x03")
			p.until(t, run.finished)
			if run.err != nil || strings.Count(run.diagnostics.String(), "Viewer detached") != 1 {
				t.Fatalf("detach result: %v %q", run.err, &run.diagnostics)
			}
			if !tc.colored && (strings.Contains(p.output.String(), "38;2;") || strings.Contains(p.output.String(), "48;2;")) {
				t.Fatal("monochrome view emitted RGB color")
			}
			p.restored(t)
		})
	}
}

func TestPTYEarlyExitDrainsDelayedRepliesAndReportsIdleOnce(t *testing.T) {
	p := newWatchPTY(t)
	p.delayReplies = true
	gate := make(chan struct{})
	source := ptySourceFixture()
	source.idle, source.gate = true, gate
	run := startPTYWatch(t, p, source, true)
	p.until(t, func() bool { return p.queries[ansi.RequestBackgroundColor] > 0 })
	close(gate)
	p.until(t, run.finished)
	for range 3 {
		p.pump(t)
	}
	p.restored(t)
	if p.queries[ansi.RequestPrimaryDeviceAttributes] == 0 {
		t.Fatal("no shutdown reply-drain barrier")
	}
	if !errors.Is(run.err, presentation.ErrNoSession) || !strings.Contains(ansi.Strip(p.output.String()), "No active monitoring session") {
		t.Fatalf("idle was not presented: %v %q", run.err, p.output.String())
	}
	if !errors.Is(run.err, presentation.ErrReported) {
		t.Fatal("already-presented idle would be printed again by CLI")
	}
}

func TestPTYExternalCancellationRestoresTerminalAndDetachesOnce(t *testing.T) {
	p := newWatchPTY(t)
	p.delayReplies = true
	run := startPTYWatch(t, p, ptySourceFixture(), true)
	p.until(t, func() bool { return strings.Contains(p.output.String(), "Estimated time remaining") })
	run.cancel()
	p.until(t, run.finished)
	if run.err != nil || strings.Count(run.diagnostics.String(), "Viewer detached") != 1 || t.Context().Err() != nil {
		t.Fatalf("cancellation escaped the viewer or duplicated diagnostics: %v %q", run.err, &run.diagnostics)
	}
	p.restored(t)
}

func TestPTYNoQueryResponsesStillHasBoundedExit(t *testing.T) {
	p := newWatchPTY(t)
	p.delayReplies = true
	gate := make(chan struct{})
	source := ptySourceFixture()
	source.idle, source.gate = true, gate
	run := startPTYWatch(t, p, source, true)
	p.until(t, func() bool { return p.queries[ansi.RequestBackgroundColor] > 0 })
	close(gate)
	// Do not pump or answer any queries while the program shuts down.
	select {
	case <-run.done:
	case <-time.After(2 * time.Second):
		t.Fatal("terminal queries prevented exit")
	}
	if !errors.Is(run.err, presentation.ErrNoSession) {
		t.Fatal("missing terminal replies changed idle outcome", run.err)
	}
	p.restored(t)
}

type failingTerminal struct {
	*os.File
	fail atomic.Bool
}

func (w *failingTerminal) Write(b []byte) (int, error) {
	if w.fail.Load() {
		return 0, unix.EPIPE
	}
	return w.File.Write(b)
}

func TestPTYOutputFailureDoesNotBecomeSuccessfulDetach(t *testing.T) {
	p := newWatchPTY(t)
	out := &failingTerminal{File: p.slave}
	p.writer = out
	run := startPTYWatch(t, p, ptySourceFixture(), false)
	p.until(t, func() bool { return strings.Contains(p.output.String(), "Estimated time remaining") })
	out.fail.Store(true)
	select {
	case <-run.done:
		if !errors.Is(run.err, unix.EPIPE) || run.diagnostics.Len() != 0 {
			t.Fatalf("output failure changed into successful detach: %v %q", run.err, &run.diagnostics)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("output failure did not stop the viewer")
	}
	p.restored(t)
}

func TestPTYHangupStopsViewer(t *testing.T) {
	p := newWatchPTY(t)
	run := startPTYWatch(t, p, ptySourceFixture(), false)
	p.until(t, func() bool { return strings.Contains(p.output.String(), "Estimated time remaining") })
	if err := p.master.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-run.done:
		if run.err == nil {
			t.Fatal("hangup falsely reported a committed final view or deliberate detach")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("PTY hangup did not stop the viewer")
	}
	// A hung-up terminal cannot be queried/restored; it is no longer a shell
	// handoff. The unrelated parent context and monitor remain untouched.
	if t.Context().Err() != nil {
		t.Fatal("hangup canceled the parent")
	}
}
