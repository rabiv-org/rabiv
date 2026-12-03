// Package report exposes only protected observe-only report namespaces.
package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"

	input "github.com/rabiv-org/rabiv/internal/adapters/storage/input"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

type Store struct {
	Root                                    string
	ControllerUID, ControllerGID, ReportGID int
	reader, writer                          *input.Store
	session                                 string
}

func (s *Store) Open(session, assessment, summary string) error {
	if artifact.ValidateID(session) != nil || session == "." || session == ".." {
		return input.ErrUnsafe
	}
	base := filepath.Join(s.Root, session)
	if assessment != filepath.Join(base, "assessments.json") || summary != filepath.Join(base, "summary.json") {
		return input.ErrUnsafe
	}
	rc, err := input.LoadConfig(assessment)
	if err != nil {
		return err
	}
	wc, err := input.LoadConfig(summary)
	if err != nil {
		return err
	}
	if rc.ReaderUID != s.ControllerUID || rc.ReaderPrimaryGID != s.ControllerGID || wc.WriterUID != s.ControllerUID || wc.WriterGID != s.ControllerGID || rc.ReaderGID != s.ReportGID || wc.ReaderGID != s.ReportGID {
		return input.ErrUnsafe
	}
	r, err := input.OpenReader(rc)
	if err != nil {
		return err
	}
	w, err := input.OpenWriter(wc)
	if err != nil {
		_ = r.Close()
		return err
	}
	s.reader, s.writer, s.session = r, w, session
	return nil
}

func (s *Store) Read(ctx context.Context, ref artifact.ObjectReference) (monitor.JobReport, error) {
	if s.reader == nil {
		return monitor.JobReport{}, input.ErrUnsafe
	}
	b, err := s.reader.Get(ctx, ref, monitor.MaxReportBytes)
	if err != nil {
		return monitor.JobReport{}, err
	}
	r, err := monitor.DecodeReport(b)
	if err != nil || r.Assessment.SessionID != s.session {
		return r, input.ErrIntegrity
	}
	return r, nil
}

func (s *Store) ReadCheckpoint(ctx context.Context, ref artifact.ObjectReference) (verify.RuntimeCheckpointResult, error) {
	if s.reader == nil {
		return verify.RuntimeCheckpointResult{}, input.ErrUnsafe
	}
	b, err := s.reader.Get(ctx, ref, verify.MaxCheckpointResultBytes)
	if err != nil {
		return verify.RuntimeCheckpointResult{}, err
	}
	r, err := verify.DecodeCheckpointResult(b)
	if err != nil || r.SessionID != s.session {
		return r, input.ErrIntegrity
	}
	return r, nil
}

func (s *Store) PutSummary(ctx context.Context, value monitor.Summary) (artifact.ObjectReference, error) {
	if s.writer == nil || value.Version != "session-report/v1" || value.SessionID != s.session || len(value.Jobs) > 1024 {
		return artifact.ObjectReference{}, input.ErrUnsafe
	}
	b, err := json.Marshal(value)
	if err != nil || len(b) > monitor.MaxReportBytes {
		return artifact.ObjectReference{}, errors.New("session summary limit")
	}
	return s.writer.Put(ctx, "summary-"+s.session, bytes.NewReader(b), monitor.MaxReportBytes)
}

func (s *Store) Close() error {
	var err error
	if s.writer != nil {
		err = s.writer.Close()
	}
	if s.reader != nil {
		err = errors.Join(err, s.reader.Close())
	}
	return err
}
