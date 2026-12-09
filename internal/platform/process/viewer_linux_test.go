package process

import (
	"fmt"
	"strings"
	"testing"
)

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
