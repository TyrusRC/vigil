package core

import (
	"slices"
	"testing"
)

func fp(f *Finding) string {
	f.AssignIdentity()
	return f.Fingerprint
}

func TestMergeSameRoot_NeverMergesHosts(t *testing.T) {
	got := Findings{
		NewFinding("Web Cache Deception", SeverityMedium).At("https://a.test/x", ""),
		NewFinding("Web Cache Deception", SeverityMedium).At("https://b.test/x", ""),
		NewFinding("Web Cache Deception", SeverityMedium).At("https://a.test:8443/x", ""),
		NewFinding("Missing Security Header", SeverityLow).At("https://a.test/", "CSP"),
		NewFinding("Missing Security Header", SeverityLow).At("https://b.test/", "CSP"),
	}.Consolidate()
	if len(got) != 5 {
		t.Fatalf("got %d findings, want one per origin (5)", len(got))
	}
}

func TestMergeSameRoot_ParametersStayPerPath(t *testing.T) {
	got := Findings{
		NewFinding("SQL Injection (Error-Based)", SeverityHigh).At("https://a.test/a?id=1", "id"),
		NewFinding("SQL Injection (Boolean-Blind)", SeverityHigh).At("https://a.test/a?id=2", "id"),
		NewFinding("SQL Injection", SeverityHigh).At("https://a.test/b?id=1", "id"),
	}.Consolidate()
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2: /a and /b are separate bugs", len(got))
	}
}

func TestMergeSameRoot_SiteWideIssuesStayOne(t *testing.T) {
	page := func(u string) *Finding {
		return NewFinding("Missing Security Header", SeverityLow).At(u, "CSP")
	}
	first := Findings{page("https://a.test/long/path"), page("https://a.test/z")}.MergeSameRoot()
	got := append(first, page("https://a.test/")).MergeSameRoot()
	if len(got) != 1 || got[0].URL != "https://a.test/" {
		t.Fatalf("got %d findings, first at %s", len(got), got[0].URL)
	}
	urls, _ := got[0].Metadata["affected_urls"].([]string)
	if !slices.Equal(urls, []string{"https://a.test/", "https://a.test/long/path", "https://a.test/z"}) {
		t.Errorf("a second merge lost affected URLs: %v", urls)
	}
}

// The values below are a contract: consumers store fingerprints and match
// findings across releases by them. Changing one closes and reopens every
// stored finding, so it needs a new "v" prefix and a release note.
func TestFingerprintIsStable(t *testing.T) {
	sqli := NewFinding("SQL Injection (Error-Based)", SeverityHigh).At("https://A.test:443/item?id=1", "ID")
	if got := fp(sqli); got != "972130f2919082f1bccb6cab454f4764" {
		t.Errorf("fingerprint changed: %s", got)
	}
	if sqli.Class != "sql-injection" {
		t.Errorf("class = %q", sqli.Class)
	}
	header := NewFinding("Missing Security Header", SeverityLow).At("https://a.test/x", "CSP")
	if got := fp(header); got != "e7f8b82c3560dfcecf8ab79a77f3cf92" {
		t.Errorf("fingerprint changed: %s", got)
	}

	same := NewFinding("SQL Injection (Boolean-Blind)", SeverityCritical).At("https://a.test/item?id=7", "id")
	same.Evidence = "other payload"
	if fp(same) != sqli.Fingerprint {
		t.Error("technique, query value and evidence must not change the fingerprint")
	}
	for name, other := range map[string]*Finding{
		"host":      NewFinding("SQL Injection", SeverityHigh).At("https://b.test/item?id=1", "id"),
		"path":      NewFinding("SQL Injection", SeverityHigh).At("https://a.test/other?id=1", "id"),
		"parameter": NewFinding("SQL Injection", SeverityHigh).At("https://a.test/item?id=1", "q"),
		"class":     NewFinding("Command Injection", SeverityHigh).At("https://a.test/item?id=1", "id"),
	} {
		if fp(other) == sqli.Fingerprint {
			t.Errorf("a different %s must change the fingerprint", name)
		}
	}

	// A reworded label keeps its identity when the detector pins the class.
	renamed := NewFinding("Database Query Injection", SeverityHigh).At("https://a.test/item?id=1", "id")
	renamed.Class = "sql-injection"
	if fp(renamed) != sqli.Fingerprint {
		t.Error("a pinned class must keep the fingerprint")
	}
}
