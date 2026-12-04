package launcher

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rabiv-org/rabiv/internal/app/correlate"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
	"github.com/rabiv-org/rabiv/internal/platform/adminfile"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

const DefaultDeployment = "/etc/rabiv/deployment.json"

var ErrDeployment = errors.New("invalid trusted deployment")

type Principal struct {
	UID int `json:"uid"`
	GID int `json:"gid"`
}

type Principals struct {
	Controller Principal `json:"controller"`
	Fetch      Principal `json:"fetch"`
	Collector  Principal `json:"collector"`
	Worker     Principal `json:"worker"`
	Finalizer  Principal `json:"finalizer"`
	Verifier   Principal `json:"verifier"`
	Operator   Principal `json:"operator"`
}

type Groups struct {
	Control          int `json:"control"`
	Report           int `json:"report"`
	FetchCollector   int `json:"fetch_collector"`
	FetchWorker      int `json:"fetch_worker"`
	FetchFinalizer   int `json:"fetch_finalizer"`
	CaptureCollector int `json:"capture_collector"`
	WorkerFinalizer  int `json:"worker_finalizer"`
	Evidence         int `json:"evidence"`
	Artifact         int `json:"artifact"`
}

type Binaries struct {
	Rabiv     string `json:"rabiv"`
	Collector string `json:"collector"`
	Ingestor  string `json:"ingestor"`
	Verifier  string `json:"verifier"`
	Syft      string `json:"syft"`
	Tetra     string `json:"tetra"`
}

type RoleLimits struct {
	MemoryBytes    uint64 `json:"memory_bytes"`
	CPUPercent     int    `json:"cpu_percent"`
	Tasks          int    `json:"tasks"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

type Deployment struct {
	SchemaVersion    int                   `json:"schema_version"`
	ConfigPath       string                `json:"config_path"`
	SocketPath       string                `json:"socket_path"`
	StateRoot        string                `json:"state_root"`
	SessionRoot      string                `json:"session_root"`
	ReportRoot       string                `json:"report_root"`
	CredentialDir    string                `json:"credential_directory"`
	DecisionRoot     string                `json:"decision_root"`
	DockerSocket     string                `json:"docker_socket"`
	TetragonAddress  string                `json:"tetragon_address"`
	Sensors          []correlate.EventKind `json:"configured_sensors"`
	Principals       Principals            `json:"principals"`
	Groups           Groups                `json:"groups"`
	Binaries         Binaries              `json:"binaries"`
	WorkerLimits     RoleLimits            `json:"worker_limits"`
	ProcessingLimits RoleLimits            `json:"processing_limits"`
}

func LoadDeployment(path string) (Deployment, error) {
	var d Deployment
	b, err := adminfile.Read(path, 64<<10)
	if err != nil || jsoninput.Decode(b, &d, true) != nil || d.Validate() != nil {
		return d, ErrDeployment
	}
	return d, nil
}

// LoadInputs independently pins the exact operational config and policy bytes.
func (d Deployment) LoadInputs() (monitor.Config, []byte, policy.Pinned, error) {
	var zero policy.Pinned
	b, err := adminfile.Read(d.ConfigPath, monitor.MaxConfigBytes)
	if err != nil {
		return monitor.Config{}, nil, zero, ErrDeployment
	}
	c, err := monitor.DecodeConfig(b)
	if err != nil || c.ReportDirectory != d.ReportRoot {
		return c, nil, zero, ErrDeployment
	}
	p, err := adminfile.Read(c.PolicyPath, 1<<20)
	if err != nil {
		return c, nil, zero, ErrDeployment
	}
	pinned, err := policy.Decode(p)
	return c, b, pinned, err
}

func safePath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" && len(p) <= 4096 && utf8.ValidString(p) && !strings.ContainsAny(p, " :%$\\\"'") && strings.IndexFunc(p, unicode.IsControl) == -1
}

func within(a, b string) bool { return a == b || strings.HasPrefix(a, b+"/") }

func (d Deployment) Validate() error {
	if d.SchemaVersion != 1 || d.validatePrincipals() != nil || !d.WorkerLimits.valid() || !d.ProcessingLimits.valid() {
		return ErrDeployment
	}
	paths := []string{d.ConfigPath, d.SocketPath, d.StateRoot, d.SessionRoot, d.ReportRoot, d.CredentialDir, d.DecisionRoot, d.DockerSocket, d.Binaries.Rabiv, d.Binaries.Collector, d.Binaries.Ingestor, d.Binaries.Verifier, d.Binaries.Syft, d.Binaries.Tetra}
	for _, p := range paths {
		if !safePath(p) {
			return ErrDeployment
		}
	}
	for _, p := range []string{d.SessionRoot, d.ReportRoot} {
		for _, hidden := range []string{"/home", "/root", "/tmp", "/var/tmp", "/run", "/var/run"} {
			if within(p, hidden) {
				return ErrDeployment
			}
		}
	}
	if !validTelemetryAddress(d.TetragonAddress) || !validSensors(d.Sensors) {
		return ErrDeployment
	}
	return d.validateRoots()
}

func validTelemetryAddress(address string) bool {
	if strings.HasPrefix(address, "unix:///") {
		return safePath(strings.TrimPrefix(address, "unix://"))
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && ip.IsLoopback()
}

func validSensors(sensors []correlate.EventKind) bool {
	if len(sensors) == 0 || len(sensors) > 4 {
		return false
	}
	seen := map[correlate.EventKind]bool{}
	for _, s := range sensors {
		switch s {
		case correlate.ProcessExec, correlate.ProcessExit, correlate.TCPConnect, correlate.FileWriteIntent:
			if seen[s] {
				return false
			}
			seen[s] = true
		default:
			return false
		}
	}
	return true
}

func (d Deployment) validateRoots() error {
	roots := []string{d.StateRoot, d.SessionRoot, d.ReportRoot, d.CredentialDir, d.DecisionRoot}
	for i, a := range roots {
		for _, b := range roots[i+1:] {
			if within(a, b) || within(b, a) {
				return ErrDeployment
			}
		}
		for _, b := range []string{d.ConfigPath, d.SocketPath, d.DockerSocket, d.Binaries.Rabiv, d.Binaries.Collector, d.Binaries.Ingestor, d.Binaries.Verifier, d.Binaries.Syft, d.Binaries.Tetra} {
			if within(b, a) {
				return ErrDeployment
			}
		}
	}
	return nil
}

func (d Deployment) validatePrincipals() error {
	ps := []Principal{d.Principals.Controller, d.Principals.Fetch, d.Principals.Collector, d.Principals.Worker, d.Principals.Finalizer, d.Principals.Verifier, d.Principals.Operator}
	uids, gids := map[int]bool{}, map[int]bool{}
	for _, p := range ps {
		if p.UID <= 0 || p.UID > 1<<31-1 || p.GID <= 0 || p.GID > 1<<31-1 || uids[p.UID] || gids[p.GID] {
			return ErrDeployment
		}
		uids[p.UID], gids[p.GID] = true, true
	}
	g := d.Groups
	for _, id := range []int{g.Control, g.Report, g.FetchCollector, g.FetchWorker, g.FetchFinalizer, g.CaptureCollector, g.WorkerFinalizer, g.Evidence, g.Artifact} {
		if id <= 0 || id > 1<<31-1 || gids[id] {
			return ErrDeployment
		}
		gids[id] = true
	}
	return nil
}

func (l RoleLimits) valid() bool {
	return l.MemoryBytes >= 128<<20 && l.MemoryBytes <= 64<<30 && l.CPUPercent > 0 && l.CPUPercent <= 400 && l.Tasks >= 8 && l.Tasks <= 512 && l.TimeoutSeconds > 0 && l.TimeoutSeconds <= 3600
}

func (d Deployment) CheckBinaries() error {
	for _, p := range []string{d.Binaries.Rabiv, d.Binaries.Collector, d.Binaries.Ingestor, d.Binaries.Verifier, d.Binaries.Syft, d.Binaries.Tetra} {
		f, err := adminfile.Open(p)
		if err != nil {
			return ErrDeployment
		}
		i, err := f.Stat()
		_ = f.Close()
		if err != nil || i.Mode()&0111 == 0 || i.Mode()&os.ModeType != 0 {
			return ErrDeployment
		}
	}
	return nil
}
