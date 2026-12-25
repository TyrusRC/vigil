package nucleirun

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// An unusable proxy setting must not mean a direct connection.
func TestRunRefusesAnUnusableProxy(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("requested directly: %s", r.URL)
	}))
	defer srv.Close()
	selection, err := Filter{Protocol: "http"}.Select([]string{"testdata/bundle"})
	if err != nil {
		t.Fatal(err)
	}
	for _, proxy := range []string{"127.0.0.1:1", "localhost:8080", "ftp://127.0.0.1:1", "socks4://127.0.0.1:1", "http://"} {
		_, err := Run(context.Background(), Options{
			Targets: []string{srv.URL}, Root: "testdata/bundle", Selection: selection, Proxy: proxy, Results: io.Discard,
		})
		if err == nil || !strings.Contains(err.Error(), "proxy") {
			t.Errorf("%q: %v", proxy, err)
		}
	}
	for _, proxy := range []string{"", "http://127.0.0.1:8080", "HTTPS://127.0.0.1:8080", "socks5://127.0.0.1:1080"} {
		if err := ValidateProxy(proxy); err != nil {
			t.Errorf("%q: %v", proxy, err)
		}
	}
}

func TestRunReportsSkippedHosts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	selection, err := Filter{Protocol: "http"}.Select([]string{"testdata/bundle"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	summary, err := Run(ctx, Options{
		Targets: []string{"http://127.0.0.1:1"}, Root: "testdata/bundle", Selection: selection, Results: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Matches != 0 || !slices.ContainsFunc(summary.SkippedHosts, func(h string) bool { return strings.Contains(h, "127.0.0.1:1") }) {
		t.Errorf("summary %+v", summary)
	}
}

const head = "id: t\ninfo:\n  severity: info\n  tags: exposure\n"

func TestCheckLeavesOutPOSTUnlessAllowed(t *testing.T) {
	for name, body := range map[string]string{
		"method":     "http:\n  - method: POST\n    path: ['{{BaseURL}}/a']\n",
		"raw":        "http:\n  - raw:\n      - |\n        POST /a HTTP/1.1\n        Host: {{Hostname}}\n",
		"second raw": "http:\n  - raw:\n      - |\n        GET /a HTTP/1.1\n        Host: {{Hostname}}\n\n        POST /b HTTP/1.1\n",
	} {
		if _, err := (Filter{Protocol: "http"}).Check([]byte(head + body)); err == nil {
			t.Errorf("%s: selected", name)
		}
		if _, err := (Filter{Protocol: "http", AllowPOST: true}).Check([]byte(head + body)); err != nil {
			t.Errorf("%s: allowed, but %v", name, err)
		}
	}
	for _, method := range []string{"GET", "HEAD"} {
		if _, err := (Filter{Protocol: "http"}).Check([]byte(head + "http:\n  - method: " + method + "\n    path: ['{{BaseURL}}/a']\n")); err != nil {
			t.Error(method, err)
		}
	}
}

func TestCheckExpandsPayloadPaths(t *testing.T) {
	f := Filter{Protocol: "http", Excluded: func(p string) bool { return strings.Contains(p, "logout") }}
	get := func(path, extra string) string {
		return head + "http:\n  - method: GET\n    path: ['{{BaseURL}}" + path + "']\n" + extra
	}
	for name, c := range map[string]struct {
		template string
		ok       bool
	}{
		"excluded value":   {get("/{{p}}", "    payloads:\n      p: [home, logout]\n"), false},
		"split value":      {get("/log{{p}}", "    payloads:\n      p: [out]\n"), false},
		"payload file":     {get("/{{p}}", "    payloads:\n      p: words.txt\n"), false},
		"extracted value":  {get("/{{p}}", ""), false},
		"variable":         {"variables:\n  p: logout\n" + get("/{{p}}", ""), false},
		"raw payload":      {head + "http:\n  - raw:\n      - |\n        GET /§p§ HTTP/1.1\n    payloads:\n      p: [logout]\n", false},
		"harmless values":  {get("/{{p}}?x={{randstr}}", "    payloads:\n      p: [home, about]\n"), true},
		"harmless builtin": {get("/{{rand_base(5)}}", ""), true},
	} {
		if _, err := f.Check([]byte(c.template)); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
