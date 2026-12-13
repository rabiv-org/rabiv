package process

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestViewerNNPChecksExecThread(t *testing.T) {
	if os.Args[len(os.Args)-1] == "viewer-nnp-child" {
		nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
		if err != nil || nnp != 1 {
			t.Fatal("exec lost NNP", err)
		}
		return
	}
	if os.Args[len(os.Args)-1] == "viewer-nnp-thread" {
		// Occupy the leader so preparation happens on a different thread.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := clearTestThreadCapabilities(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			err := clearTestThreadCapabilities()
			if err == nil {
				err = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
			}
			if err == nil {
				err = checkViewerThread(os.Getuid(), os.Getgid(), true)
			}
			if err == nil {
				child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestViewerNNPChecksExecThread$", "--", "viewer-nnp-child")
				child.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
				err = child.Run()
			}
			done <- err
		}()
		if err := <-done; err != nil {
			t.Fatal("prepared exec thread rejected", err)
		}
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestViewerNNPChecksExecThread$", "--", "viewer-nnp-thread")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("thread-specific privilege check failed: %v %s", err, out)
	}
}

func clearTestThreadCapabilities() error {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := [2]unix.CapUserData{}
	return unix.Capset(&header, &data[0])
}

func TestViewerStatusDoesNotWeakenAcquisitionRoleChecks(t *testing.T) {
	b := []byte("Uid:\t1001\t1001\t1001\t1001\nGid:\t1002\t1002\t1002\t1002\nCapInh:\t0\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\nCapBnd:\t000001ffffffffff\nNoNewPrivs:\t1\n")
	if validateViewerStatus(b, 1001, 1002, true) != nil || validateStatus(b, 1001, 1002) == nil {
		t.Fatal("viewer bounding-set allowance leaked into acquisition roles")
	}
	for _, key := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
		unsafe := []byte(strings.Replace(string(b), fmt.Sprintf("%s:\t0", key), fmt.Sprintf("%s:\t1", key), 1))
		if validateViewerStatus(unsafe, 1001, 1002, true) == nil {
			t.Fatalf("accepted %s", key)
		}
	}
	for _, unsafe := range []string{strings.Replace(string(b), "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1), strings.Replace(string(b), "1001\t1001\t1001\t1001", "1001\t1001\t0\t1001", 1), strings.Replace(string(b), "CapEff:\t0", "CapEff:\tinvalid", 1)} {
		if validateViewerStatus([]byte(unsafe), 1001, 1002, true) == nil {
			t.Fatal("accepted unsafe viewer state")
		}
	}
}
