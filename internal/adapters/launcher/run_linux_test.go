package launcher

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/rabiv-org/rabiv/internal/app/monitor"
)

func TestGracefulRoleCancellationKeepsClientAliveUntilOwnedStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	stopped, hardCanceled := false, false
	roleErr := errors.New("interrupted role with partial ACK")
	err, cleanup := waitRole(ctx, done, func() { hardCanceled = true }, func() error { stopped = true; done <- roleErr; return nil })
	if !stopped || hardCanceled || cleanup != nil || !errors.Is(err, roleErr) {
		t.Fatalf("incorrect cancel sequence: stopped=%v killed=%v err=%v cleanup=%v", stopped, hardCanceled, err, cleanup)
	}
}

func TestRoleOutputReadinessIsBoundedAndDoesNotSwallowTrailingData(t *testing.T) {
	notifications := 0
	out := &roleOutput{limit: monitor.MaxReplyBytes, operation: monitor.StartCapture, notify: func(monitor.Reply) { notifications++ }}
	ready := `{"capture":"INPUT_STREAMS_READY","coverage":"UNKNOWN","event_loss":"UNKNOWN"}` + "\n"
	for _, b := range []byte(ready) {
		if _, err := out.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
	}
	ref := `{"id":"capture","digest":{"algorithm":"sha256","value":"` + strings.Repeat("a", 64) + `"}}`
	if _, err := out.Write([]byte(ref)); err != nil {
		t.Fatal(err)
	}
	if notifications != 1 || !knownACK(monitor.StartCapture, out.snapshot()) {
		t.Fatal("lost ready or reference")
	}
	if _, err := out.Write([]byte(" trailing")); err != nil {
		t.Fatal(err)
	}
	if knownACK(monitor.StartCapture, out.snapshot()) {
		t.Fatal("silently discarded uncommitted trailing output")
	}
}
