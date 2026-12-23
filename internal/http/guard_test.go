package http

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TyrusRC/vigil/internal/scope"
)

func get(t *testing.T, c *http.Client, url string) (*http.Response, error) {
	t.Helper()
	resp, err := c.Get(url)
	if err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	return resp, err
}

func TestStdClient_CarriesIdentityAppliedLater(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
	defer srv.Close()

	c := NewClient()
	std, anon := c.StdClient(), c.AnonymousStdClient() // created before the scan config is applied
	c.WithUserAgent("ua/1").WithCookies("sid=1").WithHeaders(map[string]string{"X-Id": "me", "Authorization": "Bearer x"})

	if _, err := get(t, std, srv.URL); err != nil {
		t.Fatal(err)
	}
	if got.Get("User-Agent") != "ua/1" || got.Get("Cookie") != "sid=1" || got.Get("X-Id") != "me" || got.Get("Authorization") != "Bearer x" {
		t.Errorf("identity missing: %v", got)
	}
	if _, err := get(t, anon, srv.URL); err != nil {
		t.Fatal(err)
	}
	if got.Get("User-Agent") != "ua/1" || got.Get("X-Id") != "me" || got.Get("Cookie") != "" || got.Get("Authorization") != "" {
		t.Errorf("anonymous client headers: %v", got)
	}

	// A header the detector sets itself wins.
	req, _ := http.NewRequest("GET", srv.URL, nil)
	req.Header.Set("Cookie", "sid=probe")
	resp, err := std.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got.Get("Cookie") != "sid=probe" {
		t.Errorf("detector cookie replaced: %q", got.Get("Cookie"))
	}
}

func TestStdClient_ScopeCoversRedirects(t *testing.T) {
	var outside atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { outside.Add(1) }))
	defer other.Close()
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, otherURL, http.StatusFound)
	}))
	defer srv.Close()
	sc, _ := scope.New([]string{"127.0.0.1"}, nil, nil, false)
	std := NewClient().WithScope(sc).StdClient()

	resp, err := get(t, std, srv.URL)
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("want the 302 itself, got %v, %v", resp, err)
	}
	if _, err := get(t, std, otherURL); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("direct out-of-scope request: %v", err)
	}
	if outside.Load() != 0 {
		t.Errorf("%d requests left the scope", outside.Load())
	}
}

func TestStdClient_KeepsCredentialsFromOtherHosts(t *testing.T) {
	var got http.Header
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1), http.StatusFound)
	}))
	defer srv.Close()
	std := NewClient().WithCookies("sid=1").WithHeaders(map[string]string{"X-Api-Key": "k", "X-Id": "me"}).StdClient()
	if _, err := get(t, std, srv.URL); err != nil {
		t.Fatal(err)
	}
	if got.Get("Cookie") != "" || got.Get("X-Api-Key") != "" || got.Get("X-Id") != "me" {
		t.Errorf("headers after a cross-host redirect: %v", got)
	}
}

func TestRateLimitCoversStdClientAndRedirectHops(t *testing.T) {
	var mu sync.Mutex
	var times []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		if r.URL.Path == "/r" {
			http.Redirect(w, r, "/end", http.StatusFound)
		}
	}))
	defer srv.Close()
	c := NewClient().WithRateLimit(20)
	start := time.Now()
	resp, err := c.Get(context.Background(), srv.URL+"/r")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := get(t, c.StdClient(), srv.URL+"/r"); err != nil {
		t.Fatal(err)
	}
	if len(times) != 4 || time.Since(start) < 140*time.Millisecond {
		t.Errorf("%d requests in %s; 4 at 20/s need at least 150ms", len(times), time.Since(start))
	}
	if resp.Duration > 40*time.Millisecond {
		t.Errorf("Duration %s includes the rate-limit wait", resp.Duration)
	}
}

func TestInvalidProxyFailsClosed(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	c := NewClient().WithProxy("not-a-proxy")
	if _, err := c.Get(context.Background(), srv.URL); err == nil {
		t.Error("request succeeded without the configured proxy")
	}
	if hits.Load() != 0 {
		t.Error("request went direct, past the configured proxy")
	}
}

func TestGatewayErrorDoesNotRepeatPOST(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusGatewayTimeout)
	}))
	defer srv.Close()
	resp, err := NewClient().Post(context.Background(), srv.URL, "a=1")
	if err != nil || resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("got %v, %v", resp, err)
	}
	if hits.Load() != 1 {
		t.Errorf("POST sent %d times", hits.Load())
	}
}

func TestHostHealthSeesClonesAndIgnoresCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	c := NewClient()
	url := srv.URL
	c.Clone().Get(context.Background(), url)
	srv.Close()
	c.Clone().Post(context.Background(), url, "a=1")
	get(t, c.StdClient(), url)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	c.Get(cancelled, url)
	if h := c.HostHealth(url); h != (HostHealth{OK: 1, Failed: 2, Run: 2, MaxRun: 2}) {
		t.Errorf("health = %+v", h)
	}
}

func TestUnsendableHeaderIsNotAHostFailure(t *testing.T) {
	c := NewClient()
	url := "http://127.0.0.1:1/"
	_, err := c.Clone().WithHeaders(map[string]string{"X-Probe": "a\r\nb"}).Get(context.Background(), url)
	if !errors.Is(err, ErrInvalidHeader) {
		t.Errorf("err = %v", err)
	}
	if h := c.HostHealth(url); h != (HostHealth{}) {
		t.Errorf("health = %+v", h)
	}
}

func TestIdentifyRaw(t *testing.T) {
	const smuggled = "GET /x HTTP/1.1\r\nHost: a\r\n\r\n"
	req := "POST / HTTP/1.1\r\nHost: a\r\nUser-Agent: old\r\nContent-Length: 30\r\n\r\n" + smuggled
	if got := IdentifyRaw(context.Background(), req); got != req {
		t.Errorf("changed without a guard: %q", got)
	}
	c := NewClient().WithUserAgent("ua/1").WithCookies("sid=1").WithHeaders(map[string]string{"X-Id": "me", "Authorization": "Bearer x"})
	want := "POST / HTTP/1.1\r\nHost: a\r\nX-Id: me\r\nUser-Agent: ua/1\r\nContent-Length: 30\r\n\r\n" + smuggled
	if got := IdentifyRaw(WithRawGuard(context.Background(), c, "http://a/", nil), req); got != want {
		t.Errorf("got %q", got)
	}
}

func TestGuardRaw(t *testing.T) {
	sc, _ := scope.New([]string{"in.example"}, nil, nil, false)
	c := NewClient().WithScope(sc)
	if err := GuardRaw(context.Background()); err != nil {
		t.Errorf("no guard attached: %v", err)
	}
	if err := GuardRaw(WithRawGuard(context.Background(), c, "https://in.example/", nil)); err != nil {
		t.Errorf("in scope: %v", err)
	}
	if err := GuardRaw(WithRawGuard(context.Background(), c, "https://out.example/", nil)); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("out of scope: %v", err)
	}
	c.WithProxy("http://127.0.0.1:8080")
	skipped := 0
	if err := GuardRaw(WithRawGuard(context.Background(), c, "https://in.example/", func() { skipped++ })); !errors.Is(err, ErrRawViaProxy) || skipped != 1 {
		t.Errorf("with a proxy: %v, reported %d times", err, skipped)
	}
}
