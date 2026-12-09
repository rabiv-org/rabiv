package live

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/presentation"
)

func frameFixture() presentation.Snapshot {
	a := presentation.NewAccumulator(128)
	a.Observe(monitor.Observation{SessionID: "session", Phase: "STARTING"})
	s := a.Freeze()
	s.Identity = presentation.Identity{SessionID: "session", InvocationID: strings.Repeat("a", 32), BootID: "boot"}
	seq, at := uint64(1), time.Now().UTC()
	s.Sequence, s.UpdatedAt = &seq, &at
	return s
}

func directoryFixture(t *testing.T) (*os.File, Config) {
	t.Helper()
	f, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	// Real filesystem operations, same UID/group. This is not production DAC evidence.
	return f, Config{UID: os.Getuid(), GID: os.Getgid(), ReportGID: os.Getgid()}
}

func TestAtomicSnapshotsUnderConcurrentReads(t *testing.T) {
	dir, c := directoryFixture(t)
	s := frameFixture()
	raw, _ := json.Marshal(s)
	if err := replaceSnapshot(t.Context(), dir, c, s.InvocationID, raw); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errorsFound := make(chan error, 4)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for ctx.Err() == nil {
				if _, err := readSnapshot(ctx, dir, c); err != nil && ctx.Err() == nil {
					errorsFound <- err
					return
				}
			}
		})
	}
	for i := 2; i <= 50; i++ {
		seq := uint64(i)
		s.Sequence = &seq
		raw, _ = json.Marshal(s)
		if err := replaceSnapshot(t.Context(), dir, c, s.InvocationID, raw); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	wg.Wait()
	close(errorsFound)
	for err := range errorsFound {
		t.Fatalf("reader saw partial/unsafe snapshot: %v", err)
	}
	if nodeFile, err := os.Open(filepath.Join(dir.Name(), "status.json")); err != nil {
		t.Fatal(err)
	} else {
		defer func() { _ = nodeFile.Close() }()
		if node(nodeFile, c.UID, c.ReportGID, 0440, false) != nil {
			t.Fatal("wrong final inode metadata")
		}
	}
}

type cancelAtPublication struct {
	context.Context
	cancel context.CancelFunc
	calls  int
}

func (c *cancelAtPublication) Err() error {
	c.calls++
	if c.calls == 2 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestInterruptedPublicationKeepsPreviousAndCleansOwnTemp(t *testing.T) {
	dir, c := directoryFixture(t)
	s := frameFixture()
	raw, _ := json.Marshal(s)
	if err := replaceSnapshot(t.Context(), dir, c, s.InvocationID, raw); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	boundary := &cancelAtPublication{Context: ctx, cancel: cancel}
	if err := replaceSnapshot(boundary, dir, c, s.InvocationID, []byte("replacement")); !errors.Is(err, context.Canceled) {
		t.Fatal("publication did not hit cancellation boundary", err)
	}
	got, err := os.ReadFile(filepath.Join(dir.Name(), "status.json"))
	if err != nil || string(got) != string(raw) {
		t.Fatal("old snapshot lost", err)
	}
	entries, err := os.ReadDir(dir.Name())
	if err != nil || len(entries) != 1 {
		t.Fatal("own temp leaked", err)
	}
}

func TestReaderRejectsUnsafeSnapshotInodesAndSchema(t *testing.T) {
	for _, kind := range []string{"hardlink", "symlink", "mode", "malformed", "oversized", "recovery"} {
		t.Run(kind, func(t *testing.T) {
			dir, c := directoryFixture(t)
			s := frameFixture()
			raw, _ := json.Marshal(s)
			if err := replaceSnapshot(t.Context(), dir, c, s.InvocationID, raw); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir.Name(), "status.json")
			switch kind {
			case "hardlink":
				if err := os.Link(path, path+"-alias"); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(path, path+"-target"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path+"-target", path); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := os.Chmod(path, 0640); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.Chmod(path, 0600); err != nil {
					t.Fatal(err)
				}
				data := []byte(`{"version":"unexpected"}`)
				if kind == "oversized" {
					data = []byte(strings.Repeat("x", presentation.MaxSnapshotBytes+1))
				}
				if kind == "recovery" {
					data = []byte(strings.Replace(string(raw), `"origin":"published"`, `"origin":"committed_summary"`, 1))
				}
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0440); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := readSnapshot(t.Context(), dir, c); !errors.Is(err, presentation.ErrInvalid) {
				t.Fatalf("accepted %s: %v", kind, err)
			}
		})
	}
}

func TestOrphansAreBoundedAndNeverAdoptedOrDeleted(t *testing.T) {
	dir, c := directoryFixture(t)
	s := frameFixture()
	raw, _ := json.Marshal(s)
	for i := 0; i < 33; i++ {
		name := filepath.Join(dir.Name(), ".pending-foreign-"+strings.Repeat("x", i))
		if err := os.WriteFile(name, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := replaceSnapshot(t.Context(), dir, c, s.InvocationID, raw); !errors.Is(err, presentation.ErrUnavailable) {
		t.Fatal("unbounded orphan recovery", err)
	}
	entries, _ := os.ReadDir(dir.Name())
	if len(entries) != 33 {
		t.Fatal("foreign orphan removed")
	}
}

func TestUnitMetadataParsingRejectsAmbiguity(t *testing.T) {
	valid := "Id=rabiv-monitor.service\nLoadState=loaded\nActiveState=active\nSubState=running\nInvocationID=" + strings.Repeat("a", 32) + "\nMainPID=42\nControlGroup=/system.slice/rabiv-monitor.service\n"
	if s, err := parseUnit(valid, "boot"); err != nil || !s.Running() {
		t.Fatal("valid unit", err)
	}
	for _, raw := range []string{valid + "MainPID=43\n", strings.Replace(valid, "MainPID=42", "MainPID=-1", 1), strings.Replace(valid, "Id=rabiv-monitor.service", "Id=other.service", 1)} {
		if _, err := parseUnit(raw, "boot"); err == nil {
			t.Fatal("ambiguous metadata accepted")
		}
	}
}
