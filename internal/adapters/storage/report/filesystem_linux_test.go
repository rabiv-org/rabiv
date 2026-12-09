package report

import (
	"context"
	"testing"

	"github.com/rabiv-org/rabiv/internal/app/monitor"
)

func TestReportBoundaryRejectsArbitraryChannelsBeforeOpening(t *testing.T) {
	s := &Store{Root: "/var/lib/rabiv/reports", ControllerUID: 2001, ControllerGID: 2001, ReportGID: 3001}
	for _, sid := range []string{"..", "../foreign", "s"} {
		if s.Open(sid, "/etc/shadow", "/tmp/out") == nil {
			t.Fatal("arbitrary report channel")
		}
	}
	if _, err := s.PutSummary(context.Background(), monitor.Summary{SessionID: "s"}); err == nil {
		t.Fatal("write without authorized store")
	}
}
