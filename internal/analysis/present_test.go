package analysis

import (
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/core"
)

func TestPresentHumanizesDetectorIDs(t *testing.T) {
	a := core.NewFinding("clickjacking_exposure", core.SeverityHigh)
	b := core.NewFinding("SQL Injection", core.SeverityCritical)
	c := core.NewFinding("Cross-Site Scripting (XSS)", core.SeverityHigh)
	Present(core.Findings{a, b, c})
	if a.Type != "Clickjacking exposure" || a.Title != a.Type {
		t.Errorf("id not humanized: type=%q title=%q", a.Type, a.Title)
	}
	if b.Type != "SQL Injection" || c.Type != "Cross-Site Scripting (XSS)" {
		t.Errorf("written titles must be left alone: %q, %q", b.Type, c.Type)
	}
}

func TestCurlCommandReplaysRequest(t *testing.T) {
	f := core.NewFinding("SQL Injection", core.SeverityCritical)
	f.URL = "https://x.test/sqli/?id=1"
	f.Request = "POST /sqli/ HTTP/1.1\r\nHost: x.test\r\nCookie: a=b\r\nContent-Length: 9\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nid=1' OR 1"
	got := CurlCommand(f)
	for _, want := range []string{"-X 'POST'", "-H 'Cookie: a=b'", "-H 'Content-Type: application/x-www-form-urlencoded'",
		`--data-raw 'id=1'\'' OR 1'`, "'https://x.test/sqli/'"} {
		if !strings.Contains(got, want) {
			t.Errorf("curl command missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "Content-Length") || strings.Contains(got, "Host:") {
		t.Errorf("curl sets Host and Content-Length itself:\n%s", got)
	}
}

func TestCurlCommandFallbacks(t *testing.T) {
	f := core.NewFinding("Missing Security Header", core.SeverityMedium)
	f.URL = "https://x.test/p?a=b'c"
	if got := CurlCommand(f); got != `curl -sk -i 'https://x.test/p?a=b'\''c'` {
		t.Errorf("no request: got %q", got)
	}
	f.URL = "javascript:alert(1)"
	if got := CurlCommand(f); got != "" {
		t.Errorf("non-http URL must give no command, got %q", got)
	}
}

func TestRepeatedTypes(t *testing.T) {
	var fs core.Findings
	for _, h := range []string{"CSP", "HSTS", "CSP", "XFO"} {
		f := core.NewFinding("Missing Security Header", core.SeverityMedium)
		f.Parameter = h
		fs = append(fs, f)
	}
	fs = append(fs, core.NewFinding("SQL Injection", core.SeverityCritical))

	got := RepeatedTypes(fs, 3)
	if len(got) != 1 || got[0].Type != "Missing Security Header" || got[0].Count != 4 {
		t.Fatalf("got %+v, want one group of 4 headers", got)
	}
	if want := []string{"CSP", "HSTS", "XFO"}; len(got[0].Subjects) != 3 || got[0].Subjects[2] != want[2] {
		t.Errorf("subjects = %v, want deduplicated %v", got[0].Subjects, want)
	}
	if len(fs) != 5 {
		t.Error("grouping must not change the findings")
	}
}
