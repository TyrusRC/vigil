//go:build linux

// Package contract runs the real vigil binary against local servers and checks
// what a program that embeds vigil relies on: the JSON on stdout, the
// completeness fields, and that every request stays in scope and is
// identifiable. Checks that look things up at third parties (cloud storage, NVD,
// npm, takeover candidates) are skipped: the tests use only loopback addresses (127.0.0.0/8 is routable on
// Linux without setup, hence the build tag).
package contract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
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
)

const (
	hostA     = "127.0.0.1"
	hostB     = "127.0.0.2"
	hostOut   = "127.0.0.3" // never in scope
	testAgent = "contract-agent/1"
	idHeader  = "X-Research-Id"
	idValue   = "contract-research-id"
	secret    = "s3cr3t-session-value-0123456789"
	bearer    = "tok-abcdefghijklmnop-987654"
)

var vigilBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "vigil-contract-")
	if err != nil {
		panic(err)
	}
	vigilBin = filepath.Join(dir, "vigil")
	build := exec.Command("go", "build", "-ldflags", "-X github.com/TyrusRC/vigil/cmd/vigil/cmd.version=v9.9.9 -X github.com/TyrusRC/vigil/cmd/vigil/cmd.commit=abc1234", "-o", vigilBin, "../../cmd/vigil")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type seen struct {
	Host, Method, Path, Body string
	Header                   http.Header
}

// site is a small vulnerable app that records every request.
type site struct {
	srv  *httptest.Server
	host string
	mu   sync.Mutex
	reqs []seen
	// onRequest, when set, is called with the number of requests so far.
	onRequest func(n int)
	home      string // replaces the front page when set
}

func (s *site) url(path string) string {
	_, port, _ := net.SplitHostPort(s.srv.Listener.Addr().String())
	return "http://" + net.JoinHostPort(s.host, port) + path
}

func (s *site) requests() []seen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]seen(nil), s.reqs...)
}

func newSite(t *testing.T, host, redirectTo string) *site {
	t.Helper()
	s := &site{host: host}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if s.home != "" {
			fmt.Fprint(w, s.home)
			return
		}
		fmt.Fprint(w, `<html><head><title>shop</title></head><body><a href="/item?id=1">item</a>
<form method="post" action="/register"><input name="username"><input name="email"><input type="submit"></form></body></html>`)
	})
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>Item %s</body></html>", r.URL.Query().Get("id"))
	})
	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>thanks</body></html>")
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTo, http.StatusFound)
	})
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		r.Body = io.NopCloser(bytes.NewReader(body))
		s.mu.Lock()
		s.reqs = append(s.reqs, seen{r.Host, r.Method, r.URL.RequestURI(), string(body), r.Header.Clone()})
		n := len(s.reqs)
		s.mu.Unlock()
		if s.onRequest != nil {
			s.onRequest(n)
		}
		w.Header().Set("Server", "nginx")
		w.Header().Set("Set-Cookie", "sid=server-issued-session-value-42; Path=/")
		w.Header().Set("Content-Type", "text/html")
		mux.ServeHTTP(w, r)
	}))
	s.srv.Listener.Close()
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", host, err)
	}
	s.srv.Listener = l
	s.srv.Start()
	t.Cleanup(s.srv.Close)
	return s
}

type result struct {
	stdout, stderr string
	code           int
	outDir         string
}

func runVigil(t *testing.T, args ...string) result {
	t.Helper()
	home := t.TempDir()
	cmd := exec.Command(vigilBin, args...)
	cmd.Dir = home
	// A bare environment: no decision-engine key, templates or proxy from the
	// machine running the tests. PATH is there for the wrapper script that starts
	// Chrome; --internal-only keeps external tools out.
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "CI=1", "TMPDIR=" + home}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	start := time.Now()
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	t.Logf("vigil finished in %s with code %d", time.Since(start).Round(time.Second), code)
	return result{stdout: out.String(), stderr: errb.String(), code: code}
}

type finding struct {
	ID          string         `json:"id"`
	Type        string         `json:"type"`
	Class       string         `json:"class"`
	Fingerprint string         `json:"fingerprint"`
	Title       string         `json:"title"`
	URL         string         `json:"url"`
	Parameter   string         `json:"parameter"`
	Metadata    map[string]any `json:"metadata"`
}

type report struct {
	Version       string `json:"version"`
	SchemaVersion string `json:"schema_version"`
	Engine        struct {
		Name, Version, Commit string
	} `json:"engine"`
	Complete   *bool  `json:"complete"`
	StopReason string `json:"stop_reason"`
	Targets    []struct {
		URL        string   `json:"url"`
		Status     string   `json:"status"`
		StopReason string   `json:"stop_reason"`
		Errors     []string `json:"errors"`
	} `json:"targets"`
	ScanResult struct {
		Findings []finding `json:"findings"`
	} `json:"scan_result"`
}

func parseReport(t *testing.T, r result) report {
	t.Helper()
	var rep report
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatalf("stdout is not one JSON document: %v\nstdout: %.300q\nstderr tail: %s", err, r.stdout, tail(r.stderr))
	}
	return rep
}

func tail(s string) string {
	if len(s) > 3000 {
		return s[len(s)-3000:]
	}
	return s
}

// common leaves out smuggling as well: it waits minutes for read timeouts on a
// keep-alive server.
func common(extra ...string) []string {
	return append([]string{"scan", "--json", "--no-oob", "--internal-only", "--rate", "400",
		"--skip", "cloud,subdomain-takeover,dep-confusion,js-dependency-audit,smuggling",
		"-A", testAgent, "-H", idHeader + ": " + idValue, "--timeout", "8m"}, extra...)
}

func fingerprints(rep report) map[string]bool {
	out := map[string]bool{}
	for _, f := range rep.ScanResult.Findings {
		out[f.Fingerprint] = true
	}
	return out
}

// TestTwoHosts is the main release check: two hosts, a redirect to a third,
// identity headers and secrets, with the JSON contract on stdout.
func TestTwoHosts(t *testing.T) {
	if testing.Short() {
		t.Skip("runs full scans")
	}
	out := newSite(t, hostOut, "/")
	a := newSite(t, hostA, out.url("/landing"))
	b := newSite(t, hostB, out.url("/landing"))
	list := filepath.Join(t.TempDir(), "targets.txt")
	targets := []string{a.url("/item?id=1"), b.url("/item?id=1"), a.url("/go")}
	if err := os.WriteFile(list, []byte(strings.Join(targets, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "report")
	args := common("-l", list, "--output-dir", outDir, "--cookie", "session="+secret, "-H", "Authorization: Bearer "+bearer)
	res := runVigil(t, args...)
	rep := parseReport(t, res)

	t.Run("engine", func(t *testing.T) {
		if rep.SchemaVersion == "" || rep.Engine.Version != "v9.9.9" || rep.Engine.Commit != "abc1234" {
			t.Errorf("engine identity missing: schema=%q engine=%+v", rep.SchemaVersion, rep.Engine)
		}
	})
	t.Run("complete", func(t *testing.T) {
		if rep.Complete == nil || !*rep.Complete || len(rep.Targets) != len(targets) {
			t.Errorf("complete=%v stop_reason=%q targets=%+v\n%s", rep.Complete, rep.StopReason, rep.Targets, tail(res.stderr))
		}
	})
	t.Run("file and stdout agree", func(t *testing.T) {
		data, err := os.ReadFile(filepath.Join(outDir, "vigil-report.json"))
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != res.stdout {
			t.Error("the report file differs from stdout")
		}
		if fi, _ := os.Stat(outDir); fi.Mode().Perm() != 0o700 {
			t.Errorf("output dir mode %v, want 0700", fi.Mode().Perm())
		}
		if fi, _ := os.Stat(filepath.Join(outDir, "vigil-report.json")); fi.Mode().Perm() != 0o600 {
			t.Errorf("report mode %v, want 0600", fi.Mode().Perm())
		}
	})
	t.Run("both hosts keep their findings", func(t *testing.T) {
		on := map[string]map[string]bool{hostA: {}, hostB: {}}
		for _, f := range rep.ScanResult.Findings {
			for h := range on {
				if strings.HasPrefix(f.URL, "http://"+h+":") {
					on[h][f.Title+"|"+f.Parameter] = true
				}
			}
			if f.Fingerprint == "" || f.Class == "" {
				t.Errorf("finding %q has no fingerprint or class", f.Title)
			}
		}
		if len(on[hostB]) == 0 {
			t.Fatal("no findings on the second host")
		}
		for k := range on[hostB] {
			if !on[hostA][k] {
				t.Errorf("%q is reported on host B but not on the identical host A", k)
			}
		}
		if n := len(fingerprints(rep)); n != len(rep.ScanResult.Findings) {
			t.Errorf("%d findings share %d fingerprints", len(rep.ScanResult.Findings), n)
		}
	})
	t.Run("no CVE from an unversioned banner", func(t *testing.T) {
		for _, f := range rep.ScanResult.Findings {
			if strings.HasPrefix(f.Type, "Known CVE") {
				t.Errorf("reported %q although no version is known", f.Type)
			}
		}
	})
	t.Run("nothing leaves the scope", func(t *testing.T) {
		for _, r := range out.requests() {
			t.Errorf("out-of-scope request: %s %s (UA %q)", r.Method, r.Path, r.Header.Get("User-Agent"))
		}
	})
	t.Run("requests carry the configured identity", func(t *testing.T) {
		missing := map[string]int{}
		all := append(a.requests(), b.requests()...)
		for _, r := range all {
			if r.Header.Get(idHeader) != idValue {
				missing[fmt.Sprintf("%s %.80s UA=%.60s", r.Method, r.Path, r.Header.Get("User-Agent"))]++
			}
		}
		i := 0
		for k, n := range missing {
			t.Errorf("%d x without %s: %s", n, idHeader, k)
			if i++; i > 40 {
				break
			}
		}
		t.Logf("%d requests, %d distinct anonymous", len(all), len(missing))
	})
	t.Run("no DROP TABLE", func(t *testing.T) {
		n := 0
		for _, r := range append(a.requests(), b.requests()...) {
			all := strings.ToUpper(r.Path + r.Body + fmt.Sprint(r.Header))
			if strings.Contains(strings.NewReplacer("%20", " ", "+", " ").Replace(all), "DROP TABLE") {
				n++
			}
		}
		if n > 0 {
			t.Errorf("%d requests carry DROP TABLE", n)
		}
	})
	t.Run("no secrets in the report", func(t *testing.T) {
		for _, s := range []string{secret, bearer, "server-issued-session-value-42"} {
			if n := strings.Count(res.stdout, s); n > 0 {
				t.Errorf("%q appears %d times in the report", s, n)
			}
		}
	})
}

// TestHostGoesDown checks that a host which stops answering is not reported as
// clean, and that the other host still is.
func TestHostGoesDown(t *testing.T) {
	if testing.Short() {
		t.Skip("runs full scans")
	}
	a := newSite(t, hostA, "/")
	b := newSite(t, hostB, "/")
	var once sync.Once
	b.onRequest = func(n int) {
		if n > 60 {
			once.Do(func() { go b.srv.Listener.Close(); go b.srv.CloseClientConnections() })
		}
	}
	list := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(list, []byte(a.url("/item?id=1")+"\n"+b.url("/item?id=1")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := runVigil(t, common("-l", list)...)
	rep := parseReport(t, res)
	if rep.Complete == nil || *rep.Complete || rep.StopReason != "target_unreachable" {
		t.Errorf("complete=%v stop_reason=%q\n%s", rep.Complete, rep.StopReason, tail(res.stderr))
	}
	if len(rep.Targets) != 2 || rep.Targets[0].Status != "complete" || rep.Targets[1].Status != "incomplete" || rep.Targets[1].StopReason != "target_unreachable" {
		t.Errorf("targets = %+v", rep.Targets)
	}
}

// TestSafe checks that --safe with a crawl changes nothing, loads nothing from
// another host and does not trip over a logout form.
func TestSafe(t *testing.T) {
	if testing.Short() {
		t.Skip("runs full scans")
	}
	out := newSite(t, hostOut, "/")
	a := newSite(t, hostA, "/")
	a.home = `<html><head><link rel="icon" href="` + out.url("/icon.png") + `"><script src="` + out.url("/lib.js") + `"></script></head>
<body><img src="` + out.url("/pixel.png") + `"><a href="/item?id=1">item</a>
<form method="post" action="/logout"><input name="t"></form>
<script>new WebSocket("` + strings.Replace(out.url("/ws"), "http", "ws", 1) + `")</script></body></html>`
	res := runVigil(t, common("--safe", "--crawl", a.url("/"))...)
	rep := parseReport(t, res)
	if rep.Complete == nil || !*rep.Complete {
		t.Errorf("stop_reason=%q targets=%+v", rep.StopReason, rep.Targets)
	}
	for _, r := range a.requests() {
		if r.Method == "PUT" || r.Method == "DELETE" || r.Method == "PATCH" || strings.HasPrefix(r.Path, "/logout") {
			t.Errorf("--safe sent %s %s", r.Method, r.Path)
		}
	}
	for _, r := range out.requests() {
		t.Errorf("request to another host: %s %s (UA %q)", r.Method, r.Path, r.Header.Get("User-Agent"))
	}
}

func TestBadProxyStopsTheScan(t *testing.T) {
	a := newSite(t, hostA, "/")
	res := runVigil(t, common("--proxy", "not-a-proxy", a.url("/"))...)
	if res.code == 0 || len(a.requests()) != 0 {
		t.Errorf("exit code %d, %d requests sent", res.code, len(a.requests()))
	}
}

func TestVersionJSON(t *testing.T) {
	var v map[string]string
	res := runVigil(t, "version", "--json")
	if err := json.Unmarshal([]byte(res.stdout), &v); err != nil {
		t.Fatalf("%v: %q", err, res.stdout)
	}
	if v["name"] != "vigil" || v["version"] != "v9.9.9" || v["commit"] != "abc1234" || v["schema_version"] == "" {
		t.Errorf("version = %v", v)
	}
}

// TestMissingZAP: ZAP is part of a scan, so a scan without it is not complete,
// unless the operator said so.
func TestMissingZAP(t *testing.T) {
	if testing.Short() {
		t.Skip("runs full scans")
	}
	for _, without := range []bool{false, true} {
		a := newSite(t, hostA, "/")
		args := []string{"scan", "--json", "--no-oob", "--safe", "--profile", "passive", "--rate", "400", "--timeout", "8m",
			"--zap-dir", t.TempDir(), "--skip", "dom-xss,dom-redirect,client-proto-pollution,postmessage", a.url("/")}
		if without {
			args = append(args, "--no-zap")
		}
		res := runVigil(t, args...)
		rep := parseReport(t, res)
		if rep.Complete == nil || *rep.Complete != without {
			t.Errorf("--no-zap=%v: complete=%v stop_reason=%q %+v", without, rep.Complete, rep.StopReason, rep.Targets)
		}
		if !without && (rep.StopReason != "tool_missing" || !strings.Contains(res.stderr, "OWASP ZAP CHECKS DID NOT RUN")) {
			t.Errorf("stop_reason=%q, stderr: %s", rep.StopReason, tail(res.stderr))
		}
	}
}
