package terminal

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
)

func Watch(ctx context.Context, w *presentation.Watcher, out, diagnostics io.Writer, r Renderer, interactive, jsonOutput bool, input io.Reader, profile colorprofile.Profile) error {
	if !interactive || jsonOutput {
		return watchStream(ctx, w, out, diagnostics, r, jsonOutput)
	}
	viewCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	tracked := &trackedOutput{Writer: out, cancel: cancel}
	var output io.Writer = tracked
	if file, ok := out.(terminalFile); ok {
		output = &trackedTerminalOutput{terminalFile: file, tracked: tracked}
	}
	m := watchModel{ctx: viewCtx, watcher: w, renderer: r, now: time.Now(), spinner: spinner.New(spinner.WithSpinner(spinner.Spinner{Frames: []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}, FPS: 125 * time.Millisecond}))}
	program := tea.NewProgram(m, tea.WithContext(viewCtx), tea.WithInput(input), tea.WithOutput(output), tea.WithColorProfile(profile), tea.WithFPS(10), tea.WithoutSignalHandler())
	model, err := program.Run()
	if tracked.Error() != nil {
		return tracked.Error()
	}
	if ctx.Err() != nil {
		_, writeErr := io.WriteString(diagnostics, "Viewer detached; monitoring was not stopped by this viewer.\n")
		return writeErr
	}
	if err != nil {
		return presentation.ErrUnavailable
	}
	final, ok := model.(watchModel)
	if !ok {
		return presentation.ErrUnavailable
	}
	if final.detached {
		_, err = io.WriteString(diagnostics, "Viewer detached; monitoring was not stopped by this viewer.\n")
		return err
	}
	if final.update.Summary != nil {
		writer := &colorprofile.Writer{Forward: tracked, Profile: profile}
		if _, err := io.Copy(writer, strings.NewReader(final.renderer.finalSummary(final.update.Summary.Value))); err != nil {
			return err
		}
	}
	if errors.Is(final.update.Err, presentation.ErrNoSession) {
		return errors.Join(presentation.ErrReported, final.update.Err)
	}
	return final.update.Err
}

// Stop only this viewer on the first output failure, including a short write.
// Keep the original error while Bubble Tea restores its terminal state.
type trackedOutput struct {
	io.Writer
	mu     sync.Mutex
	err    error
	cancel context.CancelFunc
}

func (w *trackedOutput) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err != nil {
		w.mu.Lock()
		if w.err == nil {
			w.err = err
		}
		w.mu.Unlock()
		w.cancel()
	}
	return n, err
}

func (w *trackedOutput) Error() error { w.mu.Lock(); defer w.mu.Unlock(); return w.err }

type terminalFile interface {
	io.ReadWriteCloser
	Fd() uintptr
}

// Bubble Tea needs the full terminal-file interface for dimensions, resize and
// shutdown query drainage. Fd alone silently leaves its output nonterminal.
type trackedTerminalOutput struct {
	terminalFile
	tracked *trackedOutput
}

func (w *trackedTerminalOutput) Write(b []byte) (int, error) { return w.tracked.Write(b) }

func watchStream(ctx context.Context, w *presentation.Watcher, out, diagnostics io.Writer, r Renderer, jsonOutput bool) error {
	display := streamDisplay{}
	for {
		u := w.Step(ctx)
		if ctx.Err() != nil {
			_, err := io.WriteString(diagnostics, "Viewer detached; monitoring was not stopped by this viewer.\n")
			return err
		}
		if err := display.write(out, r, u, jsonOutput); err != nil {
			return err
		}
		if u.Done {
			return u.Err
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

type streamDisplay struct {
	previous [32]byte
	state    string
}

func (d *streamDisplay) write(out io.Writer, r Renderer, u presentation.Update, jsonOutput bool) error {
	if jsonOutput {
		if u.Snapshot != nil && u.Changed {
			return json.NewEncoder(out).Encode(u.Snapshot)
		}
		return nil
	}
	var view string
	switch {
	case u.Summary != nil:
		view = r.Summary(u.Summary.Value)
	case u.Snapshot != nil:
		key := semanticKey(u)
		if key == d.previous && u.State == d.state {
			return nil
		}
		d.previous = key
		view = r.live(*u.Snapshot, u.Remaining, "", u.Notice)
	case u.State != d.state && !u.Done:
		view = stateText(u)
	}
	d.state = u.State
	if view == "" {
		return nil
	}
	_, err := io.Copy(out, strings.NewReader(view))
	return err
}

// Ignore heartbeat/countdown ticks, but retain the zero-before-ACK heading and
// uncertainty notices. Returning from stale is a separate display transition.
func semanticKey(u presentation.Update) [32]byte {
	s := u.Snapshot
	heading, _ := liveHeading(*s, u.Remaining)
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%q|%q|", heading, u.Notice)
	_, _ = fmt.Fprintf(h, "%s|%d|%d|%t|%d|%d|%d|%d|%v|%v|%d", s.Phase, s.Jobs.Admitted, s.Jobs.Omitted, s.DiscoveryIncomplete, s.Alerts.Total, s.Checkpoints.Completed, s.Checkpoints.Failed, s.Checkpoints.Skipped, s.Checkpoints.Codes, s.Limits.Codes, s.Limits.DisplayTruncated)
	if s.Checkpoints.Enabled != nil {
		_, _ = fmt.Fprint(h, *s.Checkpoints.Enabled)
	}
	_, _ = fmt.Fprintf(h, "|%d|%d|%d|%v|%d", s.Checkpoints.Requested, s.Checkpoints.Coalesced, s.Checkpoints.Omitted, s.Checkpoints.Capture, s.Alerts.DetailsOmitted)
	if s.Capture != nil {
		_, _ = fmt.Fprint(h, s.Capture.Outcome)
		if s.Capture.Ready != nil {
			_, _ = fmt.Fprint(h, *s.Capture.Ready)
		}
	}
	for _, j := range s.Jobs.Rows {
		_, _ = fmt.Fprintf(h, "|%q|%q|%q|%q|%q|%q", j.ID, j.Name, j.CIStatus, j.Binding, j.State, j.Status)
	}
	for _, a := range s.Alerts.Recent {
		_, _ = fmt.Fprintf(h, "%q", a.ID)
	}
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key
}

type pollResult struct{ presentation.Update }
type clockTick time.Time

type watchModel struct {
	ctx           context.Context
	watcher       *presentation.Watcher
	renderer      Renderer
	spinner       spinner.Model
	now, deadline time.Time
	update        presentation.Update
	detached      bool
}

func (m watchModel) poll() tea.Msg { return pollResult{m.watcher.Step(m.ctx)} }
func tickClock() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg { return clockTick(t) })
}

func (m watchModel) Init() tea.Cmd {
	commands := []tea.Cmd{m.poll, m.spinner.Tick, tickClock()}
	if m.renderer.Color {
		commands = append(commands, tea.RequestBackgroundColor)
	}
	return tea.Batch(commands...)
}

func (m watchModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch value := msg.(type) {
	case tea.KeyPressMsg:
		if value.String() == "ctrl+c" {
			m.detached = true
			return m, tea.Quit
		}
	case tea.WindowSizeMsg:
		m.renderer.Width, m.renderer.Height = value.Width, value.Height
	case tea.BackgroundColorMsg:
		m.renderer.Dark = value.IsDark()
	case clockTick:
		m.now = time.Time(value)
		return m, tickClock()
	case pollResult:
		m.update = value.Update
		if m.deadline.IsZero() {
			m.deadline = value.Deadline
		}
		if value.Done {
			return m, tea.Quit
		}
		return m, tea.Tick(time.Second, func(time.Time) tea.Msg { return m.poll() })
	case spinner.TickMsg:
		var command tea.Cmd
		m.spinner, command = m.spinner.Update(value)
		return m, command
	}
	return m, nil
}

func (m watchModel) View() tea.View {
	if m.detached {
		return tea.NewView("")
	}
	if m.update.Summary != nil {
		return tea.NewView("")
	}
	if m.update.Snapshot != nil && m.update.State == "live" {
		view := m.renderer.live(*m.update.Snapshot, max(0, m.deadline.Sub(m.now)), m.spinner.View(), m.update.Notice)
		// Tea counts a trailing newline as another row; streams keep theirs.
		return tea.NewView(strings.TrimSuffix(view, "\n"))
	}
	return tea.NewView(stateText(m.update))
}

func stateText(u presentation.Update) string {
	switch u.State {
	case "idle":
		return "No active monitoring session\nUse rabiv report list to browse committed reports.\n"
	case "stale":
		age := "Last received update: unavailable.\n"
		if u.LastUpdateAge != nil {
			age = fmt.Sprintf("Last received update: %d seconds ago.\n", max(0, int64(u.LastUpdateAge.Seconds())))
		}
		return "Live updates unavailable\n" + age + "Monitoring may still be running.\n" + text(u.Notice) + "\nCtrl+C to detach\n"
	case "unavailable":
		return "Monitoring view unavailable\nCheck service state and use rabiv report list.\n"
	default:
		return "Starting monitor\nWaiting for capture readiness.\nCtrl+C to detach\n"
	}
}
