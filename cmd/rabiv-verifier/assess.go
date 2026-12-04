package main

import (
	"context"
	"encoding/json"
	"io"
	"slices"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	provadapter "github.com/rabiv-org/rabiv/internal/adapters/provenance"
	input "github.com/rabiv-org/rabiv/internal/adapters/storage/input"
	"github.com/rabiv-org/rabiv/internal/adapters/syft"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"github.com/rabiv-org/rabiv/internal/app/verify"
	"github.com/rabiv-org/rabiv/internal/domain/policy"
	"github.com/rabiv-org/rabiv/internal/platform/adminfile"
	"github.com/rabiv-org/rabiv/internal/platform/process"
)

func runAssessment(ctx context.Context, args []string, out io.Writer) error {
	var in launcher.AssessmentInput
	if err := launcher.ReadRoleInput(args, &in); err != nil {
		return err
	}
	c, err := in.Config()
	if err != nil || validateAssessmentInput(in, c) != nil {
		return monitor.ErrRequest
	}
	pinned, err := assessmentPolicy(in)
	if err != nil {
		return err
	}
	runtime, static, reports, err := openAssessmentStores(in)
	if err != nil {
		return err
	}
	defer func() { _ = runtime.Close(); _ = static.Close(); _ = reports.Close() }()
	assessment, err := verify.Assess(ctx, verify.Sources{Runtime: runtime, Static: static}, verify.Checks{Provenance: provadapter.Parser{}.Inspect, SBOM: syft.Validate}, in.Request, pinned)
	if err != nil {
		return err
	}
	report, err := monitor.NewJobReport(in.ConfigDigest, in.Job, assessment, in.OperationCodes)
	if err != nil {
		return err
	}
	ref, err := monitor.PutReport(ctx, reports, in.Request.AssessmentID, report)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(ref)
}

func assessmentPolicy(in launcher.AssessmentInput) (policy.Pinned, error) {
	var zero policy.Pinned
	b, err := adminfile.Read(in.PolicyPath, 1<<20)
	if err != nil {
		return zero, err
	}
	p, err := policy.Decode(b)
	if err != nil || p.Reference().Digest != in.PolicyDigest {
		return zero, monitor.ErrRequest
	}
	return p, nil
}

func openAssessmentStores(in launcher.AssessmentInput) (*input.Store, *input.Store, *input.Store, error) {
	rc, err := input.LoadConfig(in.RuntimeChannel)
	if err != nil {
		return nil, nil, nil, err
	}
	sc, err := input.LoadConfig(in.StaticChannel)
	if err != nil {
		return nil, nil, nil, err
	}
	oc, err := input.LoadConfig(in.ReportChannel)
	if err != nil {
		return nil, nil, nil, err
	}
	if err = process.Check(oc.WriterUID, oc.WriterGID, []int{rc.ReaderGID, sc.ReaderGID, oc.ReaderGID}); err != nil {
		return nil, nil, nil, err
	}
	r, err := input.OpenReader(rc)
	if err != nil {
		return nil, nil, nil, err
	}
	s, err := input.OpenReader(sc)
	if err != nil {
		_ = r.Close()
		return nil, nil, nil, err
	}
	o, err := input.OpenWriter(oc)
	if err != nil {
		_ = r.Close()
		_ = s.Close()
		return nil, nil, nil, err
	}
	return r, s, o, nil
}

func validateAssessmentInput(in launcher.AssessmentInput, c monitor.Config) error {
	if in.Request.SessionID != in.SessionID || in.Request.HostID != c.HostID || !slices.Equal(in.Request.Roles, c.RuntimeRoles) {
		return monitor.ErrRequest
	}
	for _, alert := range in.Request.CheckpointAlerts {
		if alert.ConfigDigest != in.ConfigDigest {
			return monitor.ErrRequest
		}
	}
	selected := c.SelectionFor(in.Job.Name)
	if (selected != nil) != in.Request.StaticApplicable || selected != nil && (in.Request.Selection == nil || !selected.Equal(*in.Request.Selection)) {
		return monitor.ErrRequest
	}
	return nil
}
