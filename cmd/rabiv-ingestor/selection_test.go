package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/rabiv-org/rabiv/internal/app/ingest"
)

const selectedRequest = `{"subjects":["dist/*.bin","release/中文-$%.tar"],"provenance":"release-*-metadata.json","sbom":""}`

func TestLegacyWorkerArgumentsRemainExact(t *testing.T) {
	o, err := parseWorker([]string{"--subject", "dist/exact.bin", "--profile", "/etc/rabiv/worker.json"})
	if err != nil || o.selection != nil || len(o.subjects) != 1 || o.subjects[0] != "dist/exact.bin" || o.archive.ProvenanceEntry != "artifacts-metadata.json" || o.archive.Limits.Archive != 32<<20 || o.maxSBOM != 8<<20 {
		t.Fatalf("legacy behavior: %+v %v", o, err)
	}
	selected, err := parseWorker([]string{"--selection-json", selectedRequest})
	if err != nil || selected.selection == nil || selected.selection.Subjects[1] != "release/中文-$%.tar" {
		t.Fatalf("selection identity: %+v %v", selected, err)
	}
}

func TestSelectionFlagRejectsAmbiguityAndMalformedRequests(t *testing.T) {
	for _, args := range [][]string{
		{"--selection-json", ""},
		{"--selection-json", selectedRequest, "--subject", "dist/exact.bin"},
		{"--selection-json", selectedRequest, "--provenance-entry", "override.json"},
		{"--selection-json", strings.Replace(selectedRequest, `"sbom":""`, `"sbom":null`, 1)},
		{"--selection-json", `{"subjects":["../escape"],"provenance":"","sbom":""}`},
		{"--selection-json", selectedRequest + `{}`},
	} {
		if _, err := parseWorker(args); !errors.Is(err, ingest.ErrSelection) {
			t.Fatalf("accepted %v: %v", args, err)
		}
	}
}

func TestFinalizerSelectionIsBoundAndLegacyWorkerRefRulesRemain(t *testing.T) {
	o, err := parseFinalize([]string{"--selection-json", selectedRequest})
	if err != nil || o.selection == nil || len(o.subjects) != 2 || o.subjects[0] != "dist/*.bin" {
		t.Fatalf("bound finalizer selection: %+v %v", o, err)
	}
	legacy, err := parseFinalize([]string{"--subject", "dist/exact.bin"})
	if err != nil || legacy.selection != nil || legacy.subjects[0] != "dist/exact.bin" {
		t.Fatalf("legacy finalization: %+v %v", legacy, err)
	}
	if _, err := parseFinalize([]string{"--selection-json", selectedRequest, "--worker-ref", ""}); err == nil {
		t.Fatal("accepted explicit empty reference")
	}
}
