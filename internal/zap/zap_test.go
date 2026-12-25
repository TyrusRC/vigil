package zap

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/core"
)

func archive(t *testing.T, files map[string]string) (string, string) {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, content := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte(content))
	}
	w.Close()
	path := filepath.Join(t.TempDir(), "a.zip")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return path, hex.EncodeToString(sum[:])
}

func TestFetch(t *testing.T) {
	good, sum := archive(t, map[string]string{archiveRoot + "/" + jarName: "jar", archiveRoot + "/plugin/x.zap": "x"})
	data, _ := os.ReadFile(good)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(data) }))
	defer srv.Close()

	dir := t.TempDir()
	for _, from := range []string{"", good} { // the second run replaces the first
		got, err := fetch(t.Context(), dir, from, srv.URL, sum)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(got, jarName)); err != nil {
			t.Fatal(err)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temporary files left: %v", entries)
	}

	empty := t.TempDir()
	if _, err := fetch(t.Context(), empty, good, "", archiveSHA256); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Errorf("a wrong checksum gave %v", err)
	}
	evil, evilSum := archive(t, map[string]string{"../evil": "x"})
	if _, err := fetch(t.Context(), empty, evil, "", evilSum); err == nil {
		t.Error("a path outside the directory was unpacked")
	}
	if entries, _ := os.ReadDir(empty); len(entries) != 0 {
		t.Errorf("a refused archive left %v", entries)
	}
}

func TestRun_MissingZAPIsItsOwnError(t *testing.T) {
	_, err := Run(context.Background(), Job{Settings: Settings{Dir: t.TempDir()}})
	if !errors.Is(err, ErrMissing) || !strings.Contains(err.Error(), "vigil tools install zap") {
		t.Errorf("err = %v", err)
	}
}

func TestRun_RefusesWhatItCannotDo(t *testing.T) {
	for _, s := range []Settings{{MemoryMB: 100}, {MemoryMB: 100000}, {Definitions: []Definition{{Kind: OpenAPI, Path: "x"}}}} {
		if _, err := Run(context.Background(), Job{Settings: s}); err == nil || errors.Is(err, ErrMissing) {
			t.Errorf("%+v: err = %v", s, err)
		}
	}
}

func TestJavaMajor(t *testing.T) {
	for out, want := range map[string]int{
		`openjdk version "21.0.13.1" 2026-11-17`: 21, `openjdk version "17" 2021-09-14`: 17, `java version "1.8.0_402"`: 8, "nonsense": 0,
	} {
		if got := javaMajor(out); got != want {
			t.Errorf("%s: %d", out, got)
		}
	}
}

func TestSettings_MethodsFollowTheSafetyLevel(t *testing.T) {
	for _, c := range []struct {
		s    Settings
		want string
	}{
		{Settings{Passive: true, SubmitForms: true}, "GET HEAD"},
		{Settings{Safe: true}, "GET HEAD"},
		{Settings{Safe: true, SubmitForms: true, AllowDestructive: true}, "GET HEAD"},
		{Settings{}, "GET HEAD OPTIONS"},
		{Settings{SubmitForms: true}, "GET HEAD OPTIONS POST"},
	} {
		if got := strings.Join(c.s.methods(), " "); got != c.want {
			t.Errorf("%+v: %s", c.s, got)
		}
	}
}

func TestSettings_SafeRunsFewerRules(t *testing.T) {
	safe := (&Settings{Safe: true, SubmitForms: true}).rules()
	if !slices.Contains(safe, "40018") || !slices.Contains(safe, "40012") {
		t.Errorf("safe must keep the ordinary rules: %v", safe)
	}
	for _, id := range slices.Concat(unsafeRules, postRules) {
		if slices.Contains(safe, id) {
			t.Errorf("rule %s runs with safe", id)
		}
	}
	for _, id := range unsafeRules {
		if !slices.Contains((&Settings{}).rules(), id) {
			t.Errorf("rule %s does not exist or was dropped for every scan", id)
		}
	}
}

func sqli() alert {
	return alert{
		PluginID: "40018", AlertRef: "40018", Name: "SQL Injection - MySQL", Risk: "High", Confidence: "Low",
		URL: "http://a.test/item?id=1%27&x=2", Param: "id", Attack: "1'", Evidence: "SQL syntax", CWE: "89",
		Reference: "https://owasp.org/x\nnot-a-url", Tags: map[string]string{"OWASP_2021_A03": "", "WSTG-v42-INPV-05": "", "CWE-89": ""},
	}
}

func TestAlert_Finding(t *testing.T) {
	a := sqli()
	f := a.finding()
	if f.Type != "SQL Injection" || f.Tool != Tool || f.Severity != core.SeverityHigh || f.Confidence != core.ConfidenceLow ||
		f.URL != "http://a.test/item?id=&x=2" || f.Parameter != "id" || !slices.Equal(f.CWE, []string{"CWE-89"}) ||
		!slices.Equal(f.Top10, []string{"A03:2021"}) || !slices.Equal(f.WSTG, []string{"WSTG-INPV-05"}) || len(f.References) != 1 ||
		!strings.Contains(f.Evidence, "Attack: 1'") {
		t.Errorf("%+v", f)
	}
	m := message{RequestHeader: "GET http://a.test/item?id=1 HTTP/1.1\r\nhost: a.test\r\n\r\n", ResponseHeader: "HTTP/1.1 500 X\r\n\r\n", ResponseBody: strings.Repeat("a", maxEvidenceBody+5)}
	m.attach(f)
	if f.Request != "GET /item?id=1 HTTP/1.1\r\nhost: a.test\r\n\r\n" || !strings.Contains(f.Response, "5 more bytes truncated") {
		t.Errorf("exchange: %q", f.Request)
	}
	a.Confidence = "False Positive"
	if a.finding() != nil {
		t.Error("a false positive became a finding")
	}
}

func TestConsolidate_FoldsIntoVigilsFindings(t *testing.T) {
	native := core.NewFinding("SQL Injection (Error-Based)", core.SeverityCritical).At("http://a.test/item?id=1&x=2", "id").ByTool("sqli")
	header := core.NewFinding("Missing Security Header", core.SeverityLow).At("http://a.test/", "X-Frame-Options").ByTool("secheaders-detector")
	a := sqli()
	other := sqli()
	other.Param, other.URL = "x", "http://a.test/item?id=1&x=2%27"
	elsewhere := sqli()
	elsewhere.URL = "http://b.test/item?id=1%27"
	frame := alert{PluginID: "10020", AlertRef: "10020-1", Name: "Missing Anti-clickjacking Header", Risk: "Medium", Confidence: "Medium", URL: "http://a.test/deep/page", Param: "x-frame-options"}

	before := native.DeduplicationKey()
	got := Consolidate(core.Findings{a.finding(), native, other.finding(), header, elsewhere.finding(), frame.finding()})
	if len(got) != 4 {
		for _, f := range got {
			t.Logf("%s %s %s %s", f.Tool, f.Type, f.URL, f.Parameter)
		}
		t.Fatalf("%d findings, want 4", len(got))
	}
	for _, f := range []*core.Finding{native, header} {
		if !slices.Contains(got, f) {
			t.Errorf("%s lost to ZAP", f.Type)
		}
		if by, _ := f.Metadata["detected_by"].([]string); !slices.Equal(by, []string{f.Tool, Tool}) {
			t.Errorf("%s: detected_by = %v", f.Type, by)
		}
	}
	if native.DeduplicationKey() != before {
		t.Error("the identity of vigil's finding changed")
	}
}
