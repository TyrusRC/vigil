package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/scanner"
)

func TestApplySkipDisablesNamedDetectors(t *testing.T) {
	cfg := scanner.DefaultInternalConfig()
	cfg.EnableCSRF, cfg.EnableCORS = true, true
	if err := applySkip(cfg, []string{"csrf", " CORS "}); err != nil {
		t.Fatal(err)
	}
	if cfg.EnableCSRF || cfg.EnableCORS {
		t.Errorf("csrf/cors still enabled: csrf=%v cors=%v", cfg.EnableCSRF, cfg.EnableCORS)
	}
}

func TestApplySkipRejectsUnknownName(t *testing.T) {
	err := applySkip(scanner.DefaultInternalConfig(), []string{"csrff"})
	if err == nil || !strings.Contains(err.Error(), "csrff") {
		t.Fatalf("want error naming the typo, got %v", err)
	}
}

func TestDetectorClassesFieldsExist(t *testing.T) {
	cfg := scanner.DefaultInternalConfig()
	for _, c := range detectorClasses {
		// A skip must not error and must resolve to a real config field.
		if err := applySkip(cfg, []string{c.name}); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestPrintDetectorListMarksOptIn(t *testing.T) {
	var buf bytes.Buffer
	printDetectorList(&buf)
	out := buf.String()
	if !strings.Contains(out, "sqli") || !strings.Contains(out, "opt-in") {
		t.Errorf("unexpected list output:\n%s", out)
	}
}

func TestSpeedPresetsAreValid(t *testing.T) {
	if _, ok := speedPresets[speedSlow]; !ok {
		t.Fatal("slow preset missing")
	}
	if speedPresets[speedSlow].ratePerSec <= 0 {
		t.Error("slow must cap the request rate")
	}
}
