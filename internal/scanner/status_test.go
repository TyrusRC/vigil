package scanner

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	nethttp "net/http"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/detection/smuggling"
	"github.com/TyrusRC/vigil/internal/http"
	"github.com/TyrusRC/vigil/internal/scope"
)

func mustTargets(t *testing.T, urls ...string) []*core.Target {
	t.Helper()
	var out []*core.Target
	for _, u := range urls {
		target, err := core.NewTarget(u)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, target)
	}
	return out
}

func TestRunStatus_ReportsEachTarget(t *testing.T) {
	r := newRunStatus(mustTargets(t, "https://a.test/", "https://b.test/", "https://c.test/"))
	r.page("https://a.test/", "", nil, nil)
	r.page("https://b.test/", "", nil, nil)
	r.page("https://b.test/crawled", StopTimeLimit, []string{"cut short"}, []string{"q (query)", "q (query)"})
	r.problem("https://c.test/", StopInterrupted, "not scanned")

	got, reason := r.finish()
	if reason != StopInterrupted {
		t.Errorf("overall reason = %q", reason)
	}
	for i, want := range []string{TargetComplete, TargetIncomplete, TargetNotScanned} {
		if got[i].Status != want {
			t.Errorf("%s: status %q, want %q", got[i].URL, got[i].Status, want)
		}
	}
	if b := got[1]; b.Pages != 2 || !slices.Equal(b.UntestedParameters, []string{"q (query)"}) ||
		!slices.Equal(b.Errors, []string{"https://b.test/crawled: cut short"}) {
		t.Errorf("target b = %+v", b)
	}
}

func TestStopReasonOf(t *testing.T) {
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	for want, ctx := range map[string]context.Context{"": context.Background(), StopTimeLimit: expired, StopInterrupted: cancelled} {
		if got := stopReasonOf(ctx); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestAnswers(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(nethttp.ResponseWriter, *nethttp.Request) {}))
	client := http.NewClient()
	if !answers(context.Background(), client, srv.URL) {
		t.Error("a live host must count as answering")
	}
	srv.Close()
	client = http.NewClient()
	if answers(context.Background(), client, srv.URL) {
		t.Error("a closed host must not count as answering")
	}
}

func TestRawProbeBehindProxyIsReported(t *testing.T) {
	s := &InternalScanner{client: http.NewClient().WithProxy("http://127.0.0.1:1"), shortfall: &shortfall{}}
	ctx := http.WithRawGuard(context.Background(), s.client, "http://127.0.0.1:1/", s.rawProbeSkipped)
	if _, _, err := smuggling.SendRawRequest(ctx, "127.0.0.1:1", "GET / HTTP/1.1\r\n\r\n", time.Second); err == nil {
		t.Fatal("the probe must not run")
	}
	if s.shortfall.reason != StopError || len(s.shortfall.errors) != 1 {
		t.Errorf("shortfall = %q %v", s.shortfall.reason, s.shortfall.errors)
	}
}

func TestScanWithoutBrowserIsIncomplete(t *testing.T) {
	srv := httptest.NewServer(nethttp.NotFoundHandler())
	defer srv.Close()
	config := GetProfile("quick").Config
	config.EnablePostMsg = true
	config.EnableOOB = false
	config.ChromePath = filepath.Join(t.TempDir(), "no-chrome")
	s, err := NewInternalScanner(config)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the browser is judged before any traffic
	got, err := s.Scan(ctx, mustTargets(t, srv.URL)[0], &Config{})
	if err != nil {
		t.Fatal(err)
	}
	if got.StopReason == "" || !strings.Contains(strings.Join(got.Errors, "\n"), "no usable Chrome") {
		t.Errorf("stop reason %q, errors %v", got.StopReason, got.Errors)
	}
}

func TestGuardBrowserRequest(t *testing.T) {
	sc, err := scope.New([]string{"a.test"}, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	s := &InternalScanner{client: http.NewClient().WithScope(sc), config: &InternalScanConfig{Scope: sc}}
	for _, c := range []struct {
		url               string
		asset             bool
		allowed, whenSafe bool
	}{
		{"https://a.test/app.js", true, true, true},
		{"https://cdn.test/lib.js", true, true, false},
		{"https://cdn.test/page", false, false, false},
		{"https://a.test/logout", true, false, false},
		{"https://cdn.test/logout", true, false, false},
	} {
		for safe, want := range map[bool]bool{false: c.allowed, true: c.whenSafe} {
			s.config.Safe = safe
			if _, err := s.guardBrowserRequest(context.Background(), c.url, c.asset); (err == nil) != want {
				t.Errorf("%s asset=%v safe=%v: %v", c.url, c.asset, safe, err)
			}
		}
	}
}

func TestExpandWithCrawl_DropsOutOfScopeURLs(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<a href="/next">n</a><form action="/logout" method="post"><input name="t"></form>`))
	}))
	defer srv.Close()
	sc, err := scope.New([]string{"127.0.0.1"}, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	s := &InternalScanner{client: http.NewClient().WithScope(sc), config: &InternalScanConfig{Scope: sc, EnableStateCrawl: true, CrawlMaxPages: 5}}
	var got []string
	for _, target := range expandWithCrawl(context.Background(), s, mustTargets(t, srv.URL+"/"), false, func(string, error) {}) {
		got = append(got, target.URL())
	}
	if !slices.Contains(got, srv.URL+"/next") || slices.Contains(got, srv.URL+"/logout") {
		t.Errorf("targets = %v", got)
	}
}

func TestFlushPartialFindingsRedactsACopy(t *testing.T) {
	f := core.NewFinding("X", core.SeverityLow)
	f.Evidence = "secret"
	dir := t.TempDir()
	flushPartialFindings(&sync.Mutex{}, &core.Findings{f}, dir, func(fs core.Findings) { fs[0].Evidence = "masked" })
	data, err := os.ReadFile(filepath.Join(dir, "vigil-partial.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "secret") || f.Evidence != "secret" {
		t.Errorf("file %s, finding %q", data, f.Evidence)
	}
}
