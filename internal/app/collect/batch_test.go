package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	v1 "github.com/rabiv-org/rabiv/contracts/v1"
	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

func TestProduceBatchSharesEvidenceWithoutCrossJobScopes(t *testing.T) {
	c, jobs := evidenceFixture()
	for i := range c.Containers {
		c.Containers[i].RunnerSystemID = "s_test"
	}
	c.Interrupted = true
	c.Dropped = 3
	objects := &memory{data: map[string][]byte{}}
	raw, _ := json.Marshal(c)
	capRef, err := objects.Put(context.Background(), "capture", bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	targets := []Target{{Build: jobs[0], WorkflowID: "w1", ManifestID: "m1"}, {Build: jobs[1], WorkflowID: "w2", ManifestID: "m2"}}
	results, err := ProduceBatch(context.Background(), objects, objects, BatchRequest{Capture: capRef, Targets: targets, ID: "shared-evidence", RunnerSystemID: "s_test", HostID: c.HostID, BootID: c.BootID, At: c.Window.Until, MaxCapture: 1 << 20})
	if err != nil || len(results) != 2 || len(objects.data) != 4 {
		t.Fatalf("batch: %+v objects=%d err=%v", results, len(objects.data), err)
	}
	for _, out := range results {
		if out.Reference == nil {
			t.Fatal("missing committed ref")
		}
		m, err := v1.DecodeEvidenceManifest(objects.data[out.Reference.ID])
		if err != nil || m.State != v1.Failed || m.Payload == nil || m.Payload.Reference.ID != "shared-evidence" || len(m.Payload.Scopes) != 1 || m.Build.Identity != out.Build {
			t.Fatalf("manifest: %+v %v", m, err)
		}
		if m.Payload.EventLoss.Count == nil || *m.Payload.EventLoss.Count != 3 {
			t.Fatal("lost interruption/loss metadata")
		}
	}
}

func TestProduceBatchRejectsDuplicateTargetsBeforeWrites(t *testing.T) {
	c, jobs := evidenceFixture()
	objects := &memory{data: map[string][]byte{}}
	target := Target{Build: jobs[0], WorkflowID: "w", ManifestID: "m"}
	_, err := ProduceBatch(context.Background(), objects, objects, BatchRequest{Capture: artifact.ObjectReference{}, Targets: []Target{target, target}, ID: "shared", RunnerSystemID: "s_test", HostID: c.HostID, BootID: c.BootID, At: c.Window.Until, MaxCapture: 1 << 20})
	if err == nil || len(objects.data) != 0 {
		t.Fatal("duplicate batch performed writes")
	}
}
