package sensitiveurl

import (
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/core"
)

func TestAnalyzeURLs_FlagsCredentialParams(t *testing.T) {
	got := AnalyzeURLs([]string{
		"https://x.test/login?user=bob&password=hunter2secret",
		"https://x.test/api?access_token=abcd1234efgh",
	})
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2", len(got))
	}
	byParam := map[string]*core.Finding{}
	for _, f := range got {
		byParam[f.Parameter] = f
	}
	if byParam["password"].Severity != core.SeverityHigh || byParam["access_token"].Severity != core.SeverityMedium {
		t.Errorf("severities = %v / %v", byParam["password"].Severity, byParam["access_token"].Severity)
	}
}

func TestAnalyzeURLs_RedactsSecretAndStripsQuery(t *testing.T) {
	f := AnalyzeURLs([]string{"https://x.test/a?api_key=SUPERSECRETVALUE"})[0]
	if strings.Contains(f.Evidence, "SUPERSECRETVALUE") || strings.Contains(f.URL, "SUPERSECRET") {
		t.Errorf("secret leaked: url=%q evidence=%q", f.URL, f.Evidence)
	}
	if f.URL != "https://x.test/a" {
		t.Errorf("url = %q, want query stripped", f.URL)
	}
}

func TestAnalyzeURLs_FlagsJWTInAnyParam(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"
	got := AnalyzeURLs([]string{"https://x.test/cb?state=" + jwt})
	if len(got) != 1 || got[0].Confidence != core.ConfidenceMedium {
		t.Fatalf("got %+v, want one medium-confidence finding", got)
	}
}

func TestAnalyzeURLs_IgnoresBenignAndShortValues(t *testing.T) {
	got := AnalyzeURLs([]string{
		"https://x.test/s?q=hello&page=2&sort=name",
		"https://x.test/s?token=1",
		"https://x.test/plain",
	})
	if len(got) != 0 {
		t.Errorf("got %d findings, want 0: %+v", len(got), got)
	}
}

func TestAnalyzeURLs_Dedupes(t *testing.T) {
	got := AnalyzeURLs([]string{"https://x.test/a?token=aaaa1111", "https://x.test/a?token=bbbb2222"})
	if len(got) != 1 {
		t.Errorf("got %d, want 1 (same path+param)", len(got))
	}
}

func TestLinksIn_ResolvesRelativeLinksWithQueries(t *testing.T) {
	body := `<a href="/go?session_id=abcdef12">x</a><img src="https://cdn.test/i.png"><form action="/f?x=1"></form>`
	links := linksIn(body, "https://x.test/")
	if len(links) != 2 || links[0] != "https://x.test/go?session_id=abcdef12" {
		t.Errorf("links = %v", links)
	}
}
