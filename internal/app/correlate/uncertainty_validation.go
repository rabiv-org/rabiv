package correlate

import (
	"errors"
	"slices"

	"github.com/rabiv-org/rabiv/internal/domain/build"
	"github.com/rabiv-org/rabiv/internal/domain/evidence"
)

func MetadataGap(code evidence.GapCode) bool {
	return code == evidence.UnresolvedScope || code == evidence.AmbiguousScope || code == evidence.ScopeMetadataUnavailable
}

// Validate checks visible metadata consistency and the M05 encoding envelope.
// Original capture bytes are not available here: it cannot authenticate the
// producer's classification or establish that omitted metadata was irrelevant.
func (u UncertaintyContext) Validate(r Result) error {
	bad := errors.New("invalid runtime uncertainty context")
	if !u.HostPIDNamespace.valid() || u.Window.Validate() != nil || u.CaptureGaps == nil || u.Jobs == nil || len(u.CaptureGaps) > 5 || len(u.Jobs) == 0 || len(u.Jobs) > 1024 {
		return bad
	}
	if !validCaptureGaps(u.CaptureGaps, r.Gaps) {
		return bad
	}
	jobs := map[build.Identity]bool{}
	var budget TargetBudget
	for _, j := range u.Jobs {
		if !j.valid(r.Gaps) || budget.Add(build.Context{Identity: j.Build}) != nil || jobs[j.Build] {
			return bad
		}
		jobs[j.Build] = true
	}
	for _, s := range r.Scopes {
		if !jobs[s.Build] || !u.HostPIDNamespace.matches(s.Execution.HostID, s.Execution.BootID) {
			return bad
		}
	}
	return nil
}

func validCaptureGaps(capture, gaps []evidence.Gap) bool {
	global := map[evidence.GapCode]bool{}
	for _, g := range capture {
		if g.Validate() != nil || global[g.Code] || !slices.Contains(gaps, g) {
			return false
		}
		global[g.Code] = true
	}
	for _, g := range gaps {
		if !MetadataGap(g.Code) && !global[g.Code] {
			return false
		}
	}
	return true
}

func (j JobUncertainty) valid(gaps []evidence.Gap) bool {
	return j.Build.Validate() == nil && j.Metadata != nil && len(j.Metadata) <= 15 && validRoleGaps(j.Metadata, gaps)
}

func validRoleGaps(rows []RoleGap, gaps []evidence.Gap) bool {
	seen := map[RoleGap]bool{}
	for _, g := range rows {
		if !MetadataGap(g.Code) || !slices.Contains(gaps, evidence.Gap{Code: g.Code}) || seen[g] || !validContextRole(g.Role) {
			return false
		}
		seen[g] = true
	}
	return true
}

func validContextRole(r build.ContainerRole) bool {
	return r == build.RoleBuild || r == build.RolePredefined || r == build.RoleCacheInit || r == build.RoleService || r == build.RoleUnknown
}

// GapsFor retains unknown roles for any selection. Event-specific resolution
// and process linkage remain in Result.Events for rule-relevant evaluation.
func (u UncertaintyContext) GapsFor(job build.Identity, roles []build.ContainerRole) []evidence.Gap {
	out := slices.Clone(u.CaptureGaps)
	for _, j := range u.Jobs {
		if j.Build != job {
			continue
		}
		for _, g := range j.Metadata {
			gap := evidence.Gap{Code: g.Code}
			if (g.Role == build.RoleUnknown || slices.Contains(roles, g.Role)) && !slices.Contains(out, gap) {
				out = append(out, gap)
			}
		}
	}
	return out
}
