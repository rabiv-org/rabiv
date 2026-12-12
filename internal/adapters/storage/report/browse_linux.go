package report

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/rabiv-org/rabiv/internal/adapters/storage/input"
	"github.com/rabiv-org/rabiv/internal/app/acquire"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/platform/adminfile"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
	"golang.org/x/sys/unix"
)

type BrowseConfig struct {
	Root                                                   string
	ControllerUID, ControllerGID, VerifierUID, VerifierGID int
	OperatorUID, OperatorGID, ReportGID                    int
}

// Browser has no writer or control port. This does not relax input.Store's
// exact ReaderUID checks: the separate read edge relies on existing report DAC.
type Browser struct {
	root               *os.File
	cfg                BrowseConfig
	adminUID, adminGID int
}

func OpenBrowser(c BrowseConfig) (*Browser, error) {
	if c.ControllerUID <= 0 || c.VerifierUID <= 0 || c.OperatorUID <= 0 || c.ControllerGID <= 0 || c.VerifierGID <= 0 || c.OperatorGID <= 0 || c.ReportGID <= 0 {
		return nil, presentation.ErrInvalid
	}
	f, err := adminfile.OpenDir(c.Root)
	if err != nil {
		return nil, browseError(err)
	}
	if checkNode(f, 0, 0, 0755, true) != nil {
		_ = f.Close()
		return nil, presentation.ErrInvalid
	}
	return &Browser{root: f, cfg: c}, nil
}

func (b *Browser) Close() error { return b.root.Close() }

func (b *Browser) Summary(ctx context.Context, session string, expected *artifact.ObjectReference) (presentation.SummaryRecord, error) {
	return b.summary(ctx, session, expected, &readBudget{left: monitor.MaxReportBytes + (16 << 10) + 1})
}

func (b *Browser) summary(ctx context.Context, session string, expected *artifact.ObjectReference, budget *readBudget) (presentation.SummaryRecord, error) {
	var record presentation.SummaryRecord
	if !presentation.ValidSession(session) || expected != nil && (expected.Validate() != nil || expected.ID != "summary-"+session) {
		return record, presentation.ErrInvalid
	}
	data, err := b.object(ctx, session, "summary", "summary-"+session, budget)
	if err != nil {
		return record, err
	}
	s, err := monitor.DecodeSummary(data)
	if err != nil || s.SessionID != session || expected != nil && acquire.Hash(data) != expected.Digest {
		return record, presentation.ErrInvalid
	}
	return presentation.SummaryRecord{Value: s, Bytes: data, Pinned: expected != nil}, nil
}

func (b *Browser) Job(ctx context.Context, summary presentation.SummaryRecord, job string) (presentation.JobRecord, error) {
	var record presentation.JobRecord
	if !presentation.ValidJobID(job) {
		return record, presentation.ErrInvalid
	}
	// Revalidate the supplied record at this adapter boundary before selecting.
	s, err := monitor.DecodeSummary(summary.Bytes)
	if err != nil || s.SessionID != summary.Value.SessionID {
		return record, presentation.ErrInvalid
	}
	for _, row := range s.Jobs {
		if row.JobID != job {
			continue
		}
		if row.State != "ASSESSED" || row.Report == nil {
			return record, presentation.ErrNotAssessed
		}
		data, err := b.object(ctx, s.SessionID, "assessments", row.Report.ID, &readBudget{left: monitor.MaxReportBytes + (16 << 10) + 1})
		if err != nil {
			return record, err
		}
		r, err := monitor.DecodeReport(data)
		if err != nil || !reportBound(r, s, row, data) {
			return record, presentation.ErrInvalid
		}
		return presentation.JobRecord{Value: r, Bytes: data}, nil
	}
	return record, presentation.ErrMissing
}

func reportBound(r monitor.JobReport, s monitor.Summary, row monitor.JobSummary, data []byte) bool {
	return acquire.Hash(data) == row.Report.Digest && r.Assessment.AssessmentID == row.Report.ID && r.Assessment.WorkflowID == "workflow-"+row.Handle && r.Assessment.SessionID == s.SessionID && r.Job.Build.Identity.JobID == row.JobID && r.ConfigDigest == s.ConfigDigest && r.Assessment.Policy.Digest == s.PolicyDigest && r.Status == row.Status
}

func (b *Browser) object(ctx context.Context, session, channel, id string, budget *readBudget) ([]byte, error) {
	if !presentation.ValidSession(session) || artifact.ValidateID(id) != nil || id == "." || id == ".." || channel != "summary" && channel != "assessments" {
		return nil, presentation.ErrInvalid
	}
	dir, err := openDirAt(b.root, session, b.adminUID, b.adminGID, 0755)
	if err != nil {
		return nil, browseError(err)
	}
	defer func() { _ = dir.Close() }()
	c, err := b.channel(ctx, dir, session, channel, budget)
	if err != nil {
		return nil, err
	}
	root, err := openDirAt(dir, channel, b.adminUID, b.adminGID, 0755)
	if err != nil {
		return nil, browseError(err)
	}
	defer func() { _ = root.Close() }()
	committed, err := openDirAt(root, "committed", c.WriterUID, c.ReaderGID, 02750)
	if err != nil {
		return nil, browseError(err)
	}
	defer func() { _ = committed.Close() }()
	return readAt(ctx, committed, "object-"+id, c.WriterUID, c.ReaderGID, 0440, monitor.MaxReportBytes, budget)
}

func (b *Browser) channel(ctx context.Context, dir *os.File, session, name string, budget *readBudget) (input.Config, error) {
	var c input.Config
	data, err := readAt(ctx, dir, name+".json", b.adminUID, b.adminGID, 0444, 16<<10, budget)
	if err != nil {
		return c, err
	}
	want := input.Config{RootDir: filepath.Join(b.cfg.Root, session, name), WriterUID: b.cfg.ControllerUID, WriterGID: b.cfg.ControllerGID, ReaderUID: b.cfg.OperatorUID, ReaderPrimaryGID: b.cfg.OperatorGID, ReaderGID: b.cfg.ReportGID}
	if name == "assessments" {
		want.WriterUID, want.WriterGID, want.ReaderUID, want.ReaderPrimaryGID = b.cfg.VerifierUID, b.cfg.VerifierGID, b.cfg.ControllerUID, b.cfg.ControllerGID
	}
	if jsoninput.Decode(data, &c, true) != nil || c != want {
		return c, presentation.ErrInvalid
	}
	return c, nil
}

var errReadBudget = errors.New("report discovery read budget exhausted")

type readBudget struct{ left int64 }

func readAt(ctx context.Context, dir *os.File, name string, uid, gid int, mode uint32, limit int64, budget *readBudget) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, browseError(err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() { _ = f.Close() }()
	if checkNode(f, uid, gid, mode, false) != nil {
		return nil, presentation.ErrInvalid
	}
	var before unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Size < 0 || before.Size > limit {
		return nil, presentation.ErrInvalid
	}
	if budget.left < before.Size+1 {
		return nil, errReadBudget
	}
	data, err := io.ReadAll(io.LimitReader(f, min(limit+1, budget.left)))
	budget.left -= int64(len(data))
	if err != nil {
		return nil, browseError(err)
	}
	var after unix.Stat_t
	if unix.Fstat(fd, &after) != nil || !unchangedFile(before, after) || int64(len(data)) != before.Size || int64(len(data)) > limit || checkNode(f, uid, gid, mode, false) != nil {
		return nil, presentation.ErrInvalid
	}
	return data, nil
}

func unchangedFile(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

func openDirAt(parent *os.File, name string, uid, gid int, mode uint32) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	if checkNode(f, uid, gid, mode, true) != nil {
		_ = f.Close()
		return nil, presentation.ErrInvalid
	}
	return f, nil
}

func checkNode(f *os.File, uid, gid int, mode uint32, directory bool) error {
	var s unix.Stat_t
	kind := uint32(unix.S_IFREG)
	if directory {
		kind = unix.S_IFDIR
	}
	if unix.Fstat(int(f.Fd()), &s) != nil || int(s.Uid) != uid || int(s.Gid) != gid || s.Mode&07777 != mode || s.Mode&unix.S_IFMT != kind || !directory && s.Nlink != 1 {
		return presentation.ErrInvalid
	}
	return nil
}

func browseError(err error) error {
	switch {
	case errors.Is(err, os.ErrPermission):
		return presentation.ErrPermission
	case errors.Is(err, os.ErrNotExist):
		return presentation.ErrMissing
	case errors.Is(err, presentation.ErrInvalid), errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
		return presentation.ErrInvalid
	default:
		return presentation.ErrUnavailable
	}
}

func (b *Browser) List(ctx context.Context, limit int) (presentation.History, error) {
	h := presentation.History{Sessions: []presentation.SessionBrief{}}
	if limit < 1 || limit > 100 {
		return h, presentation.ErrInvalid
	}
	dir, err := openDirAt(b.root, ".", b.adminUID, b.adminGID, 0755)
	if err != nil {
		return h, browseError(err)
	}
	defer func() { _ = dir.Close() }()
	deadline := time.Now().Add(5 * time.Second)
	budget := &readBudget{left: 64 << 20}
	for h.Scanned < 4096 && time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return h, ctx.Err()
		}
		entries, err := dir.ReadDir(1)
		if errors.Is(err, io.EOF) {
			return h, nil
		}
		if err != nil {
			return h, browseError(err)
		}
		h.Scanned++
		if !presentation.ValidSession(entries[0].Name()) {
			h.Invalid++
			h.Partial = true
			continue
		}
		if b.scanSummary(ctx, &h, entries[0].Name(), budget, limit) {
			return h, nil
		}
	}
	h.Partial = true
	return h, nil
}

func (b *Browser) scanSummary(ctx context.Context, h *presentation.History, session string, budget *readBudget, limit int) bool {
	r, err := b.summary(ctx, session, nil, budget)
	if errors.Is(err, errReadBudget) {
		h.Partial = true
		return true
	}
	if err != nil {
		noteHistory(h, err)
		return false
	}
	h.Sessions = append(h.Sessions, presentation.Brief(r.Value))
	slices.SortFunc(h.Sessions, func(a, c presentation.SessionBrief) int {
		if n := c.StartedAt.Compare(a.StartedAt); n != 0 {
			return n
		}
		if a.SessionID < c.SessionID {
			return -1
		}
		if a.SessionID > c.SessionID {
			return 1
		}
		return 0
	})
	if len(h.Sessions) > limit {
		h.Sessions = h.Sessions[:limit]
		h.Truncated = true
	}
	return false
}

func noteHistory(h *presentation.History, err error) {
	h.Partial = true
	switch {
	case errors.Is(err, presentation.ErrMissing):
		h.Missing++
	case errors.Is(err, presentation.ErrInvalid):
		h.Invalid++
	default:
		h.Unavailable++
	}
}
