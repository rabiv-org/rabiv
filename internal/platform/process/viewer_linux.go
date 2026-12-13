package process

import (
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// PrepareViewer restricts only the new presentation invocation. Ordinary
// Operator logins can have a nonempty bounding set; empty active capability
// sets plus inherited NNP prevent obtaining file/setuid privileges on exec.
// Acquisition roles retain the stronger CheckIdentity bounding-set contract.
// The caller must keep its OS thread locked through preparation and exec.
func PrepareViewer(uid, gid, report int) error {
	if checkViewer(uid, gid, report, false) != nil || unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil {
		return ErrCredentials
	}
	return CheckViewer(uid, gid, report)
}

func CheckViewer(uid, gid, report int) error { return checkViewer(uid, gid, report, true) }

func checkViewer(uid, gid, report int, nnp bool) error {
	if uid <= 0 || gid <= 0 || report <= 0 || report == gid || os.Getuid() != uid || os.Geteuid() != uid || os.Getgid() != gid || os.Getegid() != gid {
		return ErrCredentials
	}
	groups, err := os.Getgroups()
	if err != nil || !validGroups(gid, groups, []int{report}) {
		return ErrCredentials
	}
	return checkViewerThread(uid, gid, nnp)
}

func checkViewerThread(uid, gid int, nnp bool) error {
	b, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		return ErrCredentials
	}
	return validateViewerStatus(b, uid, gid, nnp)
}

func validateViewerStatus(b []byte, uid, gid int, nnp bool) error {
	fields := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			fields[k] = strings.TrimSpace(v)
		}
	}
	for _, key := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
		v, err := strconv.ParseUint(fields[key], 16, 64)
		if err != nil || v != 0 {
			return ErrCredentials
		}
	}
	if nnp && fields["NoNewPrivs"] != "1" {
		return ErrCredentials
	}
	return validateStatusIDs(fields, uid, gid)
}
