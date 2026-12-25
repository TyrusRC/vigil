//go:build linux

package zap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TyrusRC/vigil/internal/core"
	vigilhttp "github.com/TyrusRC/vigil/internal/http"
	"github.com/TyrusRC/vigil/internal/scope"
)

// These tests start the real ZAP against local servers. They run when
// VIGIL_ZAP_DIR points at an installation (`vigil tools install zap`).

const agent = "zap-test-agent/1"

type hit struct {
	method, uri, agent, cookie, host string
}

type app struct {
	*httptest.Server
	mu   sync.Mutex
	hits []hit
}

func (a *app) seen() []hit {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]hit(nil), a.hits...)
}

// vulnerable is a small site with one reflected XSS, one SQL error, an open
// redirect, links to another host and links that must not be followed.
func vulnerable(t *testing.T, ip string, useTLS bool, elsewhere string) *app {
	t.Helper()
	a := &app{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `<html><body><a href="/search?q=a">s</a> <a href="/item?id=1">i</a> <a href="/go?to=/">g</a>
<a href="/logout">x</a> <a href="/item/delete?id=1">d</a> <a href="/out">o</a> <a href="%s/third">t</a>
<form action="/comment" method="post"><input name="text"></form></body></html>`, elsewhere)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>Results for %s</body></html>", r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		if id := r.URL.Query().Get("id"); strings.Contains(id, "'") {
			w.WriteHeader(500)
			fmt.Fprintf(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near '%s'", html.EscapeString(id))
			return
		}
		fmt.Fprint(w, "<html><body>Item</body></html>")
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.URL.Query().Get("to"))
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/out", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere+"/landing", http.StatusFound)
	})
	a.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.hits = append(a.hits, hit{r.Method, r.URL.RequestURI(), r.UserAgent(), r.Header.Get("Cookie"), r.Host})
		a.mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		w.Header().Add("Set-Cookie", "session=visitor; Path=/")
		w.Header().Add("Set-Cookie", "theme=dark; Path=/")
		mux.ServeHTTP(w, r)
	}))
	l, err := net.Listen("tcp", ip+":0")
	if err != nil {
		t.Skipf("cannot listen on %s: %v", ip, err)
	}
	a.Listener.Close()
	a.Listener = l
	if useTLS {
		a.StartTLS()
	} else {
		a.Start()
	}
	t.Cleanup(a.Close)
	return a
}

func realJob(t *testing.T, passive bool, targets ...string) Job {
	t.Helper()
	dir := os.Getenv(EnvDir)
	if dir == "" {
		t.Skip("needs " + EnvDir)
	}
	sc, err := scope.New([]string{"127.0.0.1", "127.0.0.2"}, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	client := vigilhttp.NewClient().WithScope(sc).WithInsecure(true).WithUserAgent(agent).WithCookies("session=operator-session")
	return Job{Settings: Settings{Dir: dir, Passive: passive, Log: testLog{t}}, Targets: targets, Scope: sc, Client: client}
}

type testLog struct{ t *testing.T }

func (l testLog) Write(b []byte) (int, error) {
	l.t.Log(strings.TrimSpace(string(b)))
	return len(b), nil
}

func byType(fs core.Findings, kind string) []*core.Finding {
	var out []*core.Finding
	for _, f := range fs {
		if f.Type == kind {
			out = append(out, f)
		}
	}
	return out
}

func zapProcesses(t *testing.T) int {
	t.Helper()
	out, _ := exec.Command("pgrep", "-fc", "java.*"+jarName).Output()
	n := 0
	fmt.Sscan(string(bytes.TrimSpace(out)), &n)
	return n
}

func leftovers(t *testing.T) []string {
	t.Helper()
	dirs, _ := filepath.Glob(filepath.Join(os.TempDir(), "vigil-zap-*"))
	return dirs
}

func checkTraffic(t *testing.T, a *app, methods string) {
	t.Helper()
	hits := a.seen()
	if len(hits) == 0 {
		t.Fatal("ZAP requested nothing")
	}
	for _, h := range hits {
		if !strings.Contains(methods, h.method) {
			t.Errorf("method %s used: %s", h.method, h.uri)
		}
		if destructive.MatchString(h.uri) {
			t.Errorf("destructive link requested: %s", h.uri)
		}
		if h.agent != agent {
			t.Errorf("%s %s has User-Agent %q: it did not pass the proxy", h.method, h.uri, h.agent)
		}
		if !strings.Contains(h.cookie, "session=operator-session") || strings.Contains(h.cookie, "visitor") {
			t.Errorf("%s %s has cookie %q", h.method, h.uri, h.cookie)
		}
		if h.host != a.Listener.Addr().String() {
			t.Errorf("%s has Host %q", h.uri, h.host)
		}
	}
}

func TestRealZAP_Active(t *testing.T) {
	third := vulnerable(t, "127.0.0.3", false, "http://127.0.0.3")
	plain := vulnerable(t, "127.0.0.1", false, third.URL)
	secure := vulnerable(t, "127.0.0.2", true, third.URL)
	t.Setenv("TMPDIR", t.TempDir())
	res, err := Run(t.Context(), realJob(t, false, plain.URL+"/", secure.URL+"/"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("traffic %+v, http %d, https %d", res.Traffic, len(plain.seen()), len(secure.seen()))
	for _, f := range res.Findings {
		t.Logf("%-6s %-9s %s | %s | %s | %s %v", f.Severity, f.Confidence, f.Type, f.Title, f.URL, f.Parameter, f.CWE)
	}
	if res.TimedOut || res.Unreachable || len(res.Problems) > 0 {
		t.Errorf("not complete: %+v", res)
	}
	if n := len(third.seen()); n > 0 {
		t.Errorf("%d requests left the scope: %+v", n, third.seen())
	}
	for _, a := range []*app{plain, secure} {
		checkTraffic(t, a, "GET HEAD OPTIONS")
		for _, want := range []struct{ kind, param, cwe string }{
			{"Cross-Site Scripting (XSS)", "q", "CWE-79"}, {"SQL Injection", "id", "CWE-89"}, {"Open Redirect", "to", "CWE-601"},
		} {
			ok := false
			for _, f := range byType(res.Findings, want.kind) {
				if strings.HasPrefix(f.URL, a.URL) && f.Parameter == want.param {
					ok = true
					if len(f.CWE) != 1 || f.CWE[0] != want.cwe || !strings.HasPrefix(f.Request, "GET /") || !strings.HasPrefix(f.Response, "HTTP/1.1 ") {
						t.Errorf("incomplete finding: %+v", f)
					}
				}
			}
			if !ok {
				t.Errorf("%s in %s not found on %s", want.kind, want.param, a.URL)
			}
		}
	}
	if n := zapProcesses(t); n != 0 {
		t.Errorf("%d ZAP processes left", n)
	}
	if d := leftovers(t); len(d) > 0 {
		t.Errorf("files left: %v", d)
	}
}

func TestRealZAP_PassiveSendsNoAttacks(t *testing.T) {
	third := vulnerable(t, "127.0.0.3", false, "http://127.0.0.3")
	a := vulnerable(t, "127.0.0.1", false, third.URL)
	res, err := Run(t.Context(), realJob(t, true, a.URL+"/"))
	if err != nil {
		t.Fatal(err)
	}
	checkTraffic(t, a, "GET HEAD")
	for _, h := range a.seen() {
		if strings.ContainsAny(h.uri, "'<\"") || strings.Contains(h.uri, "%27") || strings.Contains(h.uri, "%3C") {
			t.Errorf("attack sent: %s", h.uri)
		}
	}
	if n := len(third.seen()); n > 0 {
		t.Errorf("%d requests left the scope", n)
	}
	if len(byType(res.Findings, missingHeader)) == 0 {
		t.Errorf("no passive findings: %+v", res.Findings)
	}
	t.Logf("%d requests, traffic %+v", len(a.seen()), res.Traffic)
}

func TestRealZAP_CancelKills(t *testing.T) {
	a := vulnerable(t, "127.0.0.1", false, "http://127.0.0.3")
	job := realJob(t, false, a.URL+"/")
	t.Setenv("TMPDIR", t.TempDir())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		for len(a.seen()) < 30 && ctx.Err() == nil {
			time.Sleep(20 * time.Millisecond)
		}
		if zapProcesses(t) == 0 {
			t.Error("ZAP is not running")
		}
		cancel()
	}()
	if _, err := Run(ctx, job); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if n := zapProcesses(t); n != 0 {
		t.Errorf("%d ZAP processes left", n)
	}
	if d := leftovers(t); len(d) > 0 {
		t.Errorf("files left: %v", d)
	}
	before := len(a.seen())
	time.Sleep(time.Second)
	if after := len(a.seen()); after != before {
		t.Errorf("%d requests after the stop", after-before)
	}
}
