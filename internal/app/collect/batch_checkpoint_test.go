package collect

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/rabiv-org/rabiv/internal/app/correlate"
)

func TestCheckpointBatchUsesSingleSharedObject(t *testing.T) {
	c, jobs := evidenceFixture()
	for i := range c.Containers {
		c.Containers[i].RunnerSystemID = "s_test"
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	objects := &memory{data: map[string][]byte{}}
	ref, err := objects.Put(t.Context(), c.CaptureID, bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	q := BatchRequest{Capture: ref, Targets: []Target{{Build: jobs[0], WorkflowID: "w1", ManifestID: "m1"}, {Build: jobs[1], WorkflowID: "w2", ManifestID: "m2"}}, ID: "runtime-prefix", RunnerSystemID: "s_test", HostID: c.HostID, BootID: c.BootID, At: c.Window.Until, MaxCapture: MaxCheckpointCaptureBytes}
	got, err := ProduceCheckpoint(t.Context(), objects, objects, q)
	if err != nil || got.ID != q.ID || len(objects.data) != 2 {
		t.Fatalf("shared output: ref=%+v objects=%d err=%v", got, len(objects.data), err)
	}
	var record struct {
		Version     string                        `json:"version"`
		CaptureRef  any                           `json:"capture_ref"`
		Result      correlate.Result              `json:"result"`
		Uncertainty *correlate.UncertaintyContext `json:"uncertainty"`
	}
	if err := json.Unmarshal(objects.data[got.ID], &record); err != nil || len(record.Result.Scopes) != 2 || record.Uncertainty == nil {
		t.Fatalf("lost batch scopes/context: %+v %v", record.Result.Scopes, err)
	}
	q.MaxCapture = MaxCheckpointCaptureBytes + 1
	if _, err := ProduceCheckpoint(t.Context(), objects, objects, q); err == nil {
		t.Fatal("larger early envelope accepted")
	}
}
