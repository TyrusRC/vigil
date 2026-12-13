package core

import "testing"

func TestCanonicalURL(t *testing.T) {
	same := [][2]string{
		{"HTTP://Example.com:80/a/?b=2&a=1#frag", "http://example.com/a?a=1&b=2"},
		{"https://example.com:443/x/", "https://example.com/x"},
	}
	for _, c := range same {
		if canonicalURL(c[0]) != canonicalURL(c[1]) {
			t.Errorf("canonicalURL(%q) != canonicalURL(%q)", c[0], c[1])
		}
	}
	if canonicalURL("https://example.com/a") == canonicalURL("https://example.com/b") {
		t.Error("different paths must stay distinct")
	}
}

func TestVulnClass(t *testing.T) {
	if vulnClass("SQL Injection (Error-Based)") != vulnClass("sql-injection") {
		t.Error("technique suffix and punctuation should be ignored")
	}
	if vulnClass("SQL Injection") == vulnClass("Command Injection") {
		t.Error("distinct classes must stay distinct")
	}
}

func TestFindings_Consolidate_MergesAcrossEngines(t *testing.T) {
	native := NewFinding("SQL Injection (Boolean-Blind)", SeverityHigh).At("https://x.test/a?id=1", "id")
	native.Confidence = ConfidenceHigh
	native.Request = "GET /a"
	tool := NewFinding("SQL Injection", SeverityHigh).At("https://X.test:443/a?id=1#f", "ID").ByTool("sqlmap")
	tool.Confidence = ConfidenceConfirmed
	tool.Evidence = "sqlmap proof"

	got := Findings{native, tool}.Consolidate()
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
	w := got[0]
	if w.Tool != "sqlmap" || w.Request != "GET /a" {
		t.Errorf("winner should be sqlmap with absorbed request, got tool=%q request=%q", w.Tool, w.Request)
	}
	by, _ := w.Metadata["detected_by"].([]string)
	if len(by) != 2 {
		t.Errorf("detected_by = %v, want both engines", by)
	}
}

func TestFindings_Consolidate_KeepsDistinct(t *testing.T) {
	a := NewFinding("SQL Injection", SeverityHigh).At("https://x.test/a", "id")
	b := NewFinding("Command Injection", SeverityHigh).At("https://x.test/a", "id")
	c := NewFinding("SQL Injection", SeverityHigh).At("https://x.test/a", "name")
	if got := (Findings{a, b, c}).Consolidate(); len(got) != 3 {
		t.Fatalf("got %d, want 3 distinct", len(got))
	}
}

func TestFindings_Consolidate_NeverDropsHigherSeverity(t *testing.T) {
	low := NewFinding("XSS", SeverityLow).At("https://x.test/", "q")
	low.Confidence = ConfidenceConfirmed
	crit := NewFinding("XSS", SeverityCritical).At("https://x.test/", "q")
	got := Findings{low, crit}.Consolidate()
	if len(got) != 1 || got[0].Severity != SeverityCritical {
		t.Fatalf("critical finding must survive, got %+v", got)
	}
}
