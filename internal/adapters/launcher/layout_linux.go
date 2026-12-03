package launcher

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	input "github.com/rabiv-org/rabiv/internal/adapters/storage/input"
	"github.com/rabiv-org/rabiv/internal/adapters/worker"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
	"github.com/rabiv-org/rabiv/internal/platform/adminfile"
	"golang.org/x/sys/unix"
)

type Channel struct {
	Config input.Config
	Path   string
}

type Layout struct {
	ID, Root, ReportRoot, ConfigPath, PolicyPath                     string
	Capture, FetchCollector, Evidence, Artifact, Assessment, Summary Channel
}

type JobLayout struct {
	ID, Root, Workspace, WorkerProfile        string
	FetchWorker, FetchFinalizer, WorkerResult Channel
}

func opaque(prefix string) string { return prefix + "-" + strings.ToLower(rand.Text()) }

// createDirectory never repairs or adopts an existing entry. All changes use
// the descriptor of the new exclusive directory, never a caller-supplied path.
func createDirectory(parent *os.File, name string, p Principal, mode uint32) (*os.File, error) {
	if !childName(name) {
		return nil, ErrDeployment
	}
	if err := unix.Mkdirat(int(parent.Fd()), name, 0700); err != nil {
		return nil, ErrDeployment
	}
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrDeployment
	}
	f := os.NewFile(uintptr(fd), name)
	i, err := f.Stat()
	if err != nil || i.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || i.Mode().Perm() != 0700 {
		_ = f.Close()
		return nil, ErrDeployment
	}
	if f.Chown(p.UID, p.GID) != nil || unix.Fchmod(fd, mode) != nil || verifyDirectory(f, p, mode) != nil || f.Sync() != nil {
		_ = f.Close()
		return nil, ErrDeployment
	}
	return f, nil
}

// chmod can silently clear SGID without CAP_FSETID for a different group.
// Check the pinned descriptor before accepting the protected channel layout.
func verifyDirectory(f *os.File, p Principal, mode uint32) error {
	var s unix.Stat_t
	if unix.Fstat(int(f.Fd()), &s) != nil || s.Mode&unix.S_IFMT != unix.S_IFDIR || s.Uid != uint32(p.UID) || s.Gid != uint32(p.GID) || s.Mode&07777 != mode {
		return ErrDeployment
	}
	return nil
}

func childName(name string) bool {
	return artifact.ValidateID(name) == nil && name != "." && name != ".." && !strings.ContainsRune(name, ':')
}

func writeExclusive(parent *os.File, name string, b []byte, mode uint32) error {
	if !childName(name) {
		return ErrDeployment
	}
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return ErrDeployment
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() { _ = f.Close() }()
	if writeAll(f, b) != nil || unix.Fchmod(fd, mode) != nil || f.Sync() != nil {
		return ErrDeployment
	}
	return parent.Sync()
}

func createChannel(parent *os.File, path, name string, writer, reader Principal, group int) (Channel, error) {
	c := Channel{Config: input.Config{RootDir: filepath.Join(path, name), WriterUID: writer.UID, WriterGID: writer.GID, ReaderUID: reader.UID, ReaderPrimaryGID: reader.GID, ReaderGID: group}, Path: filepath.Join(path, name+".json")}
	dir, err := createDirectory(parent, name, Principal{}, 0755)
	if err != nil {
		return c, err
	}
	defer func() { _ = dir.Close() }()
	for _, s := range []struct {
		name string
		p    Principal
		mode uint32
	}{{"staging", writer, 0700}, {"committed", Principal{UID: writer.UID, GID: group}, 02750}} {
		f, err := createDirectory(dir, s.name, s.p, s.mode)
		if err != nil {
			return c, err
		}
		_ = f.Close()
	}
	b, err := json.Marshal(c.Config)
	if err != nil || writeExclusive(parent, name+".json", b, 0444) != nil {
		return c, ErrDeployment
	}
	return c, dir.Sync()
}

func openBase(path string, mode os.FileMode) (*os.File, error) {
	f, err := adminfile.OpenDir(path)
	if err != nil {
		return nil, ErrDeployment
	}
	i, err := f.Stat()
	if err != nil || i.Mode().Perm() != mode || i.Sys().(*syscall.Stat_t).Gid != 0 {
		_ = f.Close()
		return nil, ErrDeployment
	}
	// O_PATH pins the ancestor without granting read access, but cannot fsync.
	fd, err := unix.Openat(int(f.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	_ = f.Close()
	if err != nil {
		return nil, ErrDeployment
	}
	return os.NewFile(uintptr(fd), "trusted-base"), nil
}

func (d Deployment) CreateLayout(config, policy []byte) (Layout, error) {
	var l Layout
	if os.Getuid() != 0 || os.Geteuid() != 0 || d.Validate() != nil {
		return l, ErrUnauthorized
	}
	l.ID = opaque("s")
	l.Root = filepath.Join(d.SessionRoot, l.ID)
	l.ReportRoot = filepath.Join(d.ReportRoot, l.ID)
	l.ConfigPath, l.PolicyPath = filepath.Join(l.Root, "config.json"), filepath.Join(l.Root, "policy.json")
	base, err := openBase(d.SessionRoot, 0755)
	if err != nil {
		return l, err
	}
	defer func() { _ = base.Close() }()
	dir, err := createDirectory(base, l.ID, Principal{}, 0755)
	if err != nil {
		return l, err
	}
	defer func() { _ = dir.Close() }()
	if writeExclusive(dir, "config.json", config, 0444) != nil || writeExclusive(dir, "policy.json", policy, 0444) != nil {
		return l, ErrDeployment
	}
	if err = d.createInputs(dir, &l); err != nil {
		return l, err
	}
	if err = d.createReports(&l); err != nil {
		return l, err
	}
	return l, base.Sync()
}

func (d Deployment) createInputs(dir *os.File, l *Layout) error {
	p, g := d.Principals, d.Groups
	for _, s := range []struct {
		name string
		w, r Principal
		g    int
		out  *Channel
	}{
		{"capture", Principal{}, p.Collector, g.CaptureCollector, &l.Capture},
		{"fetch-collector", p.Fetch, p.Collector, g.FetchCollector, &l.FetchCollector},
		{"evidence", p.Collector, p.Verifier, g.Evidence, &l.Evidence},
		{"artifacts", p.Finalizer, p.Verifier, g.Artifact, &l.Artifact},
	} {
		c, err := createChannel(dir, l.Root, s.name, s.w, s.r, s.g)
		if err != nil {
			return err
		}
		*s.out = c
	}
	return dir.Sync()
}

func (d Deployment) createReports(l *Layout) error {
	base, err := openBase(d.ReportRoot, 0755)
	if err != nil {
		return err
	}
	defer func() { _ = base.Close() }()
	dir, err := createDirectory(base, l.ID, Principal{}, 0755)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	l.Assessment, err = createChannel(dir, l.ReportRoot, "assessments", d.Principals.Verifier, d.Principals.Controller, d.Groups.Report)
	if err != nil {
		return err
	}
	l.Summary, err = createChannel(dir, l.ReportRoot, "summary", d.Principals.Controller, d.Principals.Operator, d.Groups.Report)
	if err != nil {
		return err
	}
	return base.Sync()
}

func (d Deployment) CreateJob(l Layout, hostNetNS uint64) (JobLayout, error) {
	j := JobLayout{ID: opaque("j")}
	if os.Getuid() != 0 || os.Geteuid() != 0 || d.Validate() != nil || !childName(l.ID) || l.Root != filepath.Join(d.SessionRoot, l.ID) {
		return j, ErrUnauthorized
	}
	base, err := openBase(l.Root, 0755)
	if err != nil {
		return j, err
	}
	defer func() { _ = base.Close() }()
	dir, err := createDirectory(base, j.ID, Principal{}, 0755)
	if err != nil {
		return j, err
	}
	defer func() { _ = dir.Close() }()
	j.Root = filepath.Join(l.Root, j.ID)
	j.Workspace = filepath.Join(j.Root, "workspace")
	j.WorkerProfile = filepath.Join(j.Root, "worker.json")
	if err = d.createJobChannels(dir, &j); err != nil {
		return j, err
	}
	f, err := createDirectory(dir, "workspace", d.Principals.Worker, 0700)
	if err != nil {
		return j, err
	}
	_ = f.Close()
	p := d.workerProfile(j, hostNetNS)
	b, err := json.Marshal(p)
	if err != nil || p.Validate() != nil || writeExclusive(dir, "worker.json", b, 0444) != nil {
		return j, ErrDeployment
	}
	return j, base.Sync()
}

func (d Deployment) createJobChannels(dir *os.File, j *JobLayout) error {
	p, g := d.Principals, d.Groups
	for _, s := range []struct {
		name string
		w, r Principal
		g    int
		out  *Channel
	}{
		{"fetch-worker", p.Fetch, p.Worker, g.FetchWorker, &j.FetchWorker},
		{"fetch-finalizer", p.Fetch, p.Finalizer, g.FetchFinalizer, &j.FetchFinalizer},
		{"worker-result", p.Worker, p.Finalizer, g.WorkerFinalizer, &j.WorkerResult},
	} {
		c, err := createChannel(dir, j.Root, s.name, s.w, s.r, s.g)
		if err != nil {
			return err
		}
		*s.out = c
	}
	return nil
}

func (d Deployment) workerProfile(j JobLayout, ns uint64) worker.Config {
	l := d.WorkerLimits
	return worker.Config{UID: d.Principals.Worker.UID, GID: d.Principals.Worker.GID, FetchReaderGID: d.Groups.FetchWorker, ResultReaderGID: d.Groups.WorkerFinalizer,
		FetchRoot: j.FetchWorker.Config.RootDir, ResultRoot: j.WorkerResult.Config.RootDir, Workspace: j.Workspace, Executable: d.Binaries.Ingestor, SyftBinary: d.Binaries.Syft, DecisionRoot: d.DecisionRoot, CredentialPaths: []string{d.CredentialDir}, HostNetNS: ns, MemoryBytes: l.MemoryBytes, CPUPercent: l.CPUPercent, Tasks: l.Tasks, TimeoutSeconds: l.TimeoutSeconds}
}
