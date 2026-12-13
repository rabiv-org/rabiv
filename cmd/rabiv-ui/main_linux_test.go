package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/adapters/presentation/terminal"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

type fakeReports struct {
	summary  presentation.SummaryRecord
	job      presentation.JobRecord
	err      error
	jobReads int
}

func (f *fakeReports) Summary(context.Context, string, *artifact.ObjectReference) (presentation.SummaryRecord, error) {
	return f.summary, f.err
}
func (f *fakeReports) Job(context.Context, presentation.SummaryRecord, string) (presentation.JobRecord, error) {
	f.jobReads++
	return f.job, f.err
}
func (f *fakeReports) List(context.Context, int) (presentation.History, error) {
	return presentation.History{Sessions: []presentation.SessionBrief{presentation.Brief(f.summary.Value)}}, f.err
}

type shortWriter struct{}

func (shortWriter) Write(b []byte) (int, error) { return len(b) / 2, nil }

func TestReportJSONPreservesExactValidatedBytesAndOutputFailures(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := monitor.Summary{Version: "session-report/v1", SessionID: "session", ConfigDigest: acquire.Hash(nil), PolicyDigest: acquire.Hash(nil), StartedAt: at, FinishedAt: at.Add(time.Minute)}
	raw, _ := json.MarshalIndent(s, "", "  ")
	raw = append(raw, '\n', ' ')
	if _, err := monitor.DecodeSummary(raw); err != nil {
		t.Fatal("invalid fixture", err)
	}
	f := &fakeReports{summary: presentation.SummaryRecord{Value: s, Bytes: raw}}
	var out bytes.Buffer
	o := presentation.Options{Command: "show", Session: "session", Format: "json"}
	if err := showReport(t.Context(), f, o, terminal.Renderer{}, &out); err != nil || !bytes.Equal(out.Bytes(), raw) {
		t.Fatal("JSON document reserialized", err)
	}
	if err := showReport(t.Context(), f, o, terminal.Renderer{}, shortWriter{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("partial output acknowledged", err)
	}
	o.Command, o.Format = "list", "styled"
	if err := showReport(t.Context(), f, o, terminal.Renderer{}, shortWriter{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal("partial styled output acknowledged", err)
	}
	if err := showReport(t.Context(), f, o, terminal.Renderer{}, &out); err != nil || f.jobReads != 0 {
		t.Fatal("history fanned out to job reports", err)
	}
	f.err = presentation.ErrPermission
	out.Reset()
	if err := showReport(t.Context(), f, o, terminal.Renderer{}, &out); !errors.Is(err, presentation.ErrPermission) || out.Len() != 0 {
		t.Fatal("read failure turned into a result", err)
	}
}
