package cmd

import (
	"bytes"
	"strings"
	"testing"
	"time"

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

func TestPrintParameterCoverageNamesUntested(t *testing.T) {
	var buf bytes.Buffer
	cov := scanner.CoverageSummary{
		TestedParams:  56,
		PendingParams: []string{"id (query)", "page (query)"},
		DroppedParams: []string{"junk (query)"},
	}
	printParameterCoverage(&buf, cov, true, []string{"https://x.example/"})
	out := buf.String()
	for _, want := range []string{"Parameters tested:  56", "time limit", "NOT tested:         3", "id (query)", "junk (query)", "Next step", "--param"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}

	buf.Reset()
	printParameterCoverage(&buf, scanner.CoverageSummary{TestedParams: 5}, false, nil)
	if strings.Contains(buf.String(), "NOT tested") {
		t.Errorf("complete scan reported untested params:\n%s", buf.String())
	}
}

func TestSummarizeNamesLimitsList(t *testing.T) {
	got := summarizeNames([]string{"a", "b", "c", "d"}, 2)
	if got != "a, b, and 2 more" {
		t.Errorf("got %q", got)
	}
}

func TestSplitTimeout(t *testing.T) {
	tests := []struct {
		total        time.Duration
		verify       bool
		wantScan     time.Duration
		wantVerifyIn time.Duration
	}{
		{10 * time.Minute, false, 10 * time.Minute, 0},
		{10 * time.Minute, true, 8 * time.Minute, 2 * time.Minute},  // a fifth
		{60 * time.Minute, true, 57 * time.Minute, 3 * time.Minute}, // capped at verifyTimeout
		{time.Minute, true, 48 * time.Second, 12 * time.Second},
	}
	for _, tt := range tests {
		scan, ver := splitTimeout(tt.total, tt.verify)
		if scan != tt.wantScan || ver != tt.wantVerifyIn {
			t.Errorf("splitTimeout(%v,%v) = %v,%v want %v,%v", tt.total, tt.verify, scan, ver, tt.wantScan, tt.wantVerifyIn)
		}
		if scan+ver != tt.total {
			t.Errorf("budgets must add up to the total for %v", tt.total)
		}
	}
}

func TestSummarizeNamesShortensLongValues(t *testing.T) {
	long := "https://www.netsparker.com/blog/web-security/sql-injection-cheat-sheet/"
	got := summarizeNames([]string{"a", long, "c"}, 2)
	if strings.Contains(got, "cheat-sheet") || !strings.Contains(got, "...") {
		t.Errorf("long value not shortened: %q", got)
	}
	if !strings.HasSuffix(got, "and 1 more") {
		t.Errorf("overflow count missing: %q", got)
	}
}
