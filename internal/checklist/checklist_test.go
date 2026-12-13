package checklist

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/TyrusRC/vigil/internal/core"
)

const sample = `- id: WEB-INJ-001
  title: Test for SQL injection
  severity: High
  test_type:
  - Automated
  - Manual
  refs:
    wstg:
    - WSTG-INJT-05
    cwe:
    - CWE-89
- id: WEB-HDR-001
  title: Check HSTS
  severity: Medium
  test_type: Automated, Manual
  refs:
    wstg:
    - WSTG-CONF-07
- id: WEB-LOG-001
  title: Review logging
  severity: Low
  test_type:
  - Config Review
  refs:
    cwe:
    - CWE-778
- id: WEB-X-001
  title: Matches only by CWE
  severity: Low
  test_type:
  - Manual
  refs:
    cwe:
    - CWE-79
`

func writeChecklist(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	web := filepath.Join(dir, "data", "01-web")
	if err := os.MkdirAll(web, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(web, "x.yaml"), []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestEvaluate(t *testing.T) {
	tests, err := Load(writeChecklist(t), []string{"web"})
	if err != nil || len(tests) != 4 {
		t.Fatalf("load: %d tests, err=%v", len(tests), err)
	}
	sqli := core.NewFinding("SQL Injection", core.SeverityHigh).At("https://x.test/a", "id")
	sqli.WSTG = []string{"WSTG-INJT-05"}
	xss := core.NewFinding("XSS", core.SeverityHigh).At("https://x.test/b", "q")
	xss.CWE = []string{"CWE-79"}

	got := map[string]Result{}
	for _, r := range Evaluate(tests, core.Findings{sqli, xss}) {
		got[r.Test.ID] = r
	}
	if r := got["WEB-INJ-001"]; r.Status != StatusFail || r.Basis != "WSTG-INJT-05" || r.Count != 1 {
		t.Errorf("sqli test = %+v", r)
	}
	if r := got["WEB-HDR-001"]; r.Status != StatusNoFinding {
		t.Errorf("automated test with no finding = %q, want %q (string test_type must parse)", r.Status, StatusNoFinding)
	}
	if r := got["WEB-LOG-001"]; r.Status != StatusManual {
		t.Errorf("config-review test = %q, want Manual", r.Status)
	}
	if r := got["WEB-X-001"]; r.Status != StatusFail || r.Basis != "CWE-79" {
		t.Errorf("CWE fallback = %+v", r)
	}
}

func TestLoad_RejectsBadInput(t *testing.T) {
	if _, err := Load(t.TempDir(), []string{"web"}); err == nil {
		t.Error("an empty directory must be rejected")
	}
	if _, err := Load(writeChecklist(t), []string{"mobile"}); err == nil {
		t.Error("an unsupported domain must be rejected")
	}
}
