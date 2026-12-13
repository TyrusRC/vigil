package analysis

import (
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/core"
)

func finding(typ string, sev core.Severity, url, param string, cwe ...string) *core.Finding {
	f := core.NewFinding(typ, sev).At(url, param)
	f.CWE = cwe
	f.Confidence = core.ConfidenceHigh
	return f
}

func TestClassify(t *testing.T) {
	cases := []struct {
		typ  string
		cwe  []string
		want string
	}{
		{"SQL Injection (Error-Based)", nil, "Injection (data store)"},
		{"Something", []string{"CWE-78"}, "Code / command execution"},
		{"Resource Exhaustion", nil, "Availability / abuse"}, // must not match "rce"
		{"Hardcoded API key", []string{"CWE-798"}, "Exposed secrets"},
		{"Missing Security Header", nil, "Security misconfiguration"},
		{"Totally Unknown", nil, "Other weakness"},
	}
	for _, c := range cases {
		if got := Classify(c.typ, c.cwe).Name; got != c.want {
			t.Errorf("Classify(%q,%v) = %q, want %q", c.typ, c.cwe, got, c.want)
		}
	}
}

func TestThreatModel_GroupsAndRanks(t *testing.T) {
	fs := core.Findings{
		finding("SQL Injection", core.SeverityCritical, "https://a.test/u?id=1", "id"),
		finding("SQL Injection", core.SeverityHigh, "https://a.test/v?id=1", "id"),
		finding("Missing Security Header", core.SeverityLow, "https://a.test/", ""),
		finding("Stack Trace", core.SeverityMedium, "https://b.test/x", ""),
	}
	m := BuildThreatModel(fs)
	if len(m.Assets) != 2 || m.Assets[0].Host != "a.test" {
		t.Fatalf("assets = %+v, want a.test first", m.Assets)
	}
	if m.Threats[0].Class != "Injection (data store)" || m.Threats[0].Count != 2 || m.Threats[0].Severity != core.SeverityCritical {
		t.Errorf("top threat = %+v", m.Threats[0])
	}
	if len(m.Stride) != len(StrideOrder) {
		t.Errorf("stride buckets = %d, want %d", len(m.Stride), len(StrideOrder))
	}
	for _, b := range m.Stride {
		if b.Category == Tampering && b.Count == 0 {
			t.Error("injection should count toward Tampering")
		}
	}
}

func TestThreatModel_Deterministic(t *testing.T) {
	fs := core.Findings{
		finding("XSS", core.SeverityHigh, "https://a.test/1", "q"),
		finding("SQL Injection", core.SeverityHigh, "https://a.test/2", "id"),
		finding("CORS", core.SeverityMedium, "https://a.test/3", ""),
	}
	a, b := BuildThreatModel(fs), BuildThreatModel(fs)
	for i := range a.Threats {
		if a.Threats[i].Class != b.Threats[i].Class {
			t.Fatal("output order must be stable")
		}
	}
}

func TestAttackMap_GraphAndPaths(t *testing.T) {
	fs := core.Findings{
		finding("Stack Trace", core.SeverityLow, "https://a.test/err", ""),             // recon
		finding("SQL Injection", core.SeverityHigh, "https://a.test/u?id=1", "id"),     // initial-access
		finding("Command Injection", core.SeverityCritical, "https://a.test/run", "c"), // execution
		finding("Stack Trace", core.SeverityLow, "https://solo.test/err", ""),          // single stage
	}
	m := BuildAttackMap(fs)
	kinds := map[string]int{}
	for _, n := range m.Nodes {
		kinds[n.Kind]++
	}
	if kinds[KindHost] != 2 || kinds[KindParam] != 2 {
		t.Errorf("node kinds = %v", kinds)
	}
	if len(m.Paths) != 1 || m.Paths[0].Host != "a.test" {
		t.Fatalf("paths = %+v, want one on a.test", m.Paths)
	}
	steps := m.Paths[0].Steps
	if len(steps) != 3 || steps[0].Stage != StageRecon || steps[2].Stage != StageExecution {
		t.Errorf("steps must be ordered recon→initial-access→execution, got %+v", steps)
	}
}

func TestEmptyInputs(t *testing.T) {
	if m := BuildAttackMap(nil); m.Nodes == nil || m.Edges == nil || m.Paths == nil {
		t.Error("empty map must serialize as [] not null")
	}
	if tm := BuildThreatModel(nil); tm.Threats == nil || tm.Assets == nil {
		t.Error("empty model must serialize as [] not null")
	}
}

func TestDescribe(t *testing.T) {
	f := finding("SQL Injection (Error-Based)", core.SeverityCritical, "https://a.test/u?id=1", "id")
	f.Confidence = core.ConfidenceConfirmed
	f.Verified = true
	f.Tool = "template-scanner:cve-2024-1"
	in := Describe(f)
	if in.Priority != PriorityFixNow || in.Class != "Injection (data store)" {
		t.Errorf("insight = %+v", in)
	}
	if in.Location != "parameter “id” on /u" || in.Fix == "" || in.Impact == "" {
		t.Errorf("location/fix/impact = %q / %q / %q", in.Location, in.Fix, in.Impact)
	}
	if len(in.Engines) != 1 || in.Engines[0] != "template cve-2024-1" {
		t.Errorf("engines = %v", in.Engines)
	}
	if h := Describe(finding("exposed-env-file", core.SeverityLow, "https://a.test/", "")).Headline; h != "Exposed env file" {
		t.Errorf("headline = %q", h)
	}
	low := Describe(finding("Banner", core.SeverityInfo, "https://a.test/", ""))
	if low.Priority != PriorityInfo {
		t.Errorf("info finding priority = %q", low.Priority)
	}
}

func TestDescribe_DetectedByAfterJSON(t *testing.T) {
	f := finding("XSS", core.SeverityHigh, "https://a.test/", "q")
	f.Metadata = map[string]interface{}{"detected_by": []interface{}{"native", "dalfox"}, "affected_count": float64(3)}
	in := Describe(f)
	if len(in.Engines) != 2 || in.Engines[1] != "dalfox" {
		t.Errorf("engines = %v", in.Engines)
	}
	if want := "parameter “q” on / (+2 more URLs)"; in.Location != want {
		t.Errorf("location = %q, want %q", in.Location, want)
	}
}

func TestMissingHeaderIsMisconfigurationNotInjection(t *testing.T) {
	f := &core.Finding{
		Type: "Missing Security Header", Severity: core.SeverityHigh,
		URL: "http://x/", Parameter: "Content-Security-Policy", CWE: []string{"CWE-79", "CWE-693"},
	}
	in := Describe(f)
	if in.Class != "Security misconfiguration" {
		t.Errorf("class = %q, want Security misconfiguration", in.Class)
	}
	if !strings.HasPrefix(in.Location, "header ") {
		t.Errorf("location = %q, want it to name a header", in.Location)
	}
}

func TestHighSeverityLowConfidenceStaysActionable(t *testing.T) {
	f := core.NewFinding("Cross-Site Scripting (XSS)", core.SeverityHigh).At("http://x/search", "q")
	f.Confidence = core.ConfidenceLow
	if got := Describe(f).Priority; got != PrioritySoon && got != PriorityFixNow {
		t.Errorf("priority = %q, want soon or fix-now", got)
	}
	low := core.NewFinding("Server banner", core.SeverityLow).At("http://x/", "")
	low.Confidence = core.ConfidenceLow
	if got := Describe(low).Priority; got == PriorityFixNow || got == PrioritySoon {
		t.Errorf("low severity promoted to %q", got)
	}
}
