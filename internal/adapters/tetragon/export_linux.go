package tetragon

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/rabiv-org/rabiv/internal/platform/adminfile"
)

var ErrExport = errors.New("native telemetry export failed")

func ValidExportAddress(address string) bool {
	if strings.HasPrefix(address, "unix:///") {
		p := strings.TrimPrefix(address, "unix://")
		return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" && len(p) <= 4096 && !strings.ContainsAny(p, " :%$\\\"'") && strings.IndexFunc(p, unicode.IsControl) == -1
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

// Export owns only the approved tetra getevents subprocess and its pipe. It
// installs no tracing policy and does not assert that any sensor is enabled.
type Export struct {
	pipe   *os.File
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
	err    error
}

func OpenExport(ctx context.Context, binary, address string) (*Export, error) {
	if !ValidExportAddress(address) {
		return nil, ErrExport
	}
	f, err := adminfile.Open(binary)
	if err != nil {
		return nil, ErrExport
	}
	i, err := f.Stat()
	_ = f.Close()
	if err != nil || i.Mode()&0111 == 0 {
		return nil, ErrExport
	}
	ctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, binary, "getevents", "--server-address", address, "-o", "json")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	reader, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, ErrExport
	}
	pipe, ok := reader.(*os.File)
	if !ok {
		cancel()
		_ = reader.Close()
		return nil, ErrExport
	}
	if err = cmd.Start(); err != nil {
		cancel()
		_ = pipe.Close()
		return nil, ErrExport
	}
	e := &Export{pipe: pipe, cancel: cancel, done: make(chan error, 1)}
	go func() { e.done <- cmd.Wait() }()
	return e, nil
}

func (e *Export) Read(p []byte) (int, error) { return e.pipe.Read(p) }

func (e *Export) Close() error {
	e.once.Do(func() {
		select {
		case err := <-e.done:
			e.cancel()
			_ = e.pipe.Close()
			if err != nil {
				e.err = ErrExport
			}
			return
		default:
		}
		e.cancel()
		_ = e.pipe.Close()
		select {
		case err := <-e.done:
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				e.err = ErrExport
			}
		case <-time.After(3 * time.Second):
			e.err = ErrExport
		}
	})
	return e.err
}
