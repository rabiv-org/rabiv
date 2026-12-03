package main

import (
	"flag"

	"github.com/rabiv-org/rabiv/internal/app/ingest"
	"github.com/rabiv-org/rabiv/internal/platform/jsoninput"
)

// Selection is delivered in the root launcher's bounded stdin argument record.
// Legacy exact selectors remain supported, but cannot override a bound request.
func parseSelection(f *flag.FlagSet, raw string) (*ingest.Selection, error) {
	selected, legacy := false, false
	f.Visit(func(v *flag.Flag) {
		switch v.Name {
		case "selection-json":
			selected = true
		case "subject", "provenance-entry", "existing-sbom-entry":
			legacy = true
		}
	})
	if !selected {
		return nil, nil
	}
	var s ingest.Selection
	if legacy || len(raw) > ingest.MaxSelectionBytes || jsoninput.Decode([]byte(raw), &s, true) != nil || s.Validate() != nil {
		return nil, ingest.ErrSelection
	}
	return &s, nil
}
