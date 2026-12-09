package monitor

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestOptionalObservationsPreserveOperationalFlowAndNotify(t *testing.T) {
	var baseKinds []string
	base, bc, br := engineFixture(t)
	base.Notify = func(e Event) { baseKinds = append(baseKinds, e.Kind) }
	before, bref, berr := base.Run(context.Background())
	e, c, r := engineFixture(t)
	var kinds, phases []string
	var timing bool
	e.Notify = func(e Event) { kinds = append(kinds, e.Kind) }
	e.Observe = func(o Observation) {
		if o.Phase != "" {
			phases = append(phases, o.Phase)
		}
		if o.NominalStart != nil {
			timing = o.NominalEnd.Sub(*o.NominalStart) == time.Duration(e.Config.Capture.DurationSeconds)*time.Second
		}
	}
	after, ref, err := e.Run(context.Background())
	if (err != nil) != (berr != nil) || ref != bref || !reflect.DeepEqual(after.Jobs, before.Jobs) || !reflect.DeepEqual(kinds, baseKinds) || !reflect.DeepEqual(c.operations, bc.operations) || after.Complete() != before.Complete() || len(r.summary.Codes) != len(br.summary.Codes) {
		t.Fatal("presentation changed core behavior", err)
	}
	want := []string{"STARTING", "CAPTURING", "DRAINING", "ACQUIRING", "PROCESSING_RUNTIME", "PROCESSING_STATIC", "ASSESSING", "FINALIZING"}
	if !timing || !reflect.DeepEqual(phases, want) {
		t.Fatalf("invented/missing phase or timing: %v", phases)
	}
}
