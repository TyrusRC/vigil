package zap

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	vigilhttp "github.com/TyrusRC/vigil/internal/http"
	"github.com/TyrusRC/vigil/internal/scope"
)

type target struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []*http.Request
}

func newTarget(t *testing.T, useTLS bool) *target {
	t.Helper()
	tg := &target{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tg.mu.Lock()
		tg.reqs = append(tg.reqs, r)
		tg.mu.Unlock()
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://elsewhere.test/", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "hello")
	})
	if useTLS {
		tg.Server = httptest.NewTLSServer(h)
	} else {
		tg.Server = httptest.NewServer(h)
	}
	t.Cleanup(tg.Close)
	return tg
}

func (tg *target) count() int { tg.mu.Lock(); defer tg.mu.Unlock(); return len(tg.reqs) }

func startProxy(t *testing.T, cfg ProxyConfig) *Proxy {
	t.Helper()
	if cfg.Client == nil {
		cfg.Client = vigilhttp.NewClient().WithInsecure(true)
	}
	if cfg.Methods == nil {
		cfg.Methods = []string{"GET", "HEAD"}
	}
	p, err := StartProxy(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// through returns a client that uses p the way ZAP does.
func through(p *Proxy, password string) *http.Client {
	u := &url.URL{Scheme: "http", Host: p.listener.Addr().String(), User: url.UserPassword(proxyUser, password)}
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func TestProxy_EnforcesTheRules(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		tg := newTarget(t, useTLS)
		other := newTarget(t, useTLS)
		sc, err := scope.New([]string{"127.0.0.1"}, nil, []string{"^/private"}, true)
		if err != nil {
			t.Fatal(err)
		}
		p := startProxy(t, ProxyConfig{Scope: sc, Targets: []string{tg.URL + "/"}})
		c := through(p, p.password)

		for _, ok := range []string{"/", "/item?id=1%27", "/redirect", "/catalogout"} {
			resp, err := c.Get(tg.URL + ok)
			if err != nil {
				t.Fatalf("%s: %v", ok, err)
			}
			resp.Body.Close()
		}
		n := tg.count()
		if n != 4 {
			t.Fatalf("%d requests arrived, want 4 (a redirect must not be followed)", n)
		}
		for _, bad := range []string{
			tg.URL + "/logout", tg.URL + "/log%6fut", tg.URL + "/log%256fut", tg.URL + "/user/delete/5", tg.URL + "/x?action=delete", tg.URL + "/x?action=%64elete",
			tg.URL + "/private/a", tg.URL + "/a/../private/a", tg.URL + "/a/%2e%2e/private/a", tg.URL + "/%70rivate/a",
			other.URL + "/", strings.Replace(tg.URL, "127.0.0.1", "127.0.0.9", 1) + "/", "http://169.254.169.254/latest/", "https://example.com/",
		} {
			req, _ := http.NewRequest("GET", bad, nil)
			if resp, err := c.Do(req); err == nil {
				t.Errorf("%s was answered with %s", bad, resp.Status)
				resp.Body.Close()
			}
		}
		for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"} {
			req, _ := http.NewRequest(m, tg.URL+"/", nil)
			if resp, err := c.Do(req); err == nil {
				t.Errorf("%s was answered with %s", m, resp.Status)
				resp.Body.Close()
			}
		}
		if got := tg.count(); got != n {
			t.Errorf("%d refused requests reached the target", got-n)
		}
		if other.count() != 0 {
			t.Error("another port of the host was reached")
		}
		tr := p.Traffic()
		if tr.Forwarded != 4 || tr.Refused[refusedMethod] == 0 || tr.Refused[refusedPath] == 0 || tr.Refused[refusedHost] == 0 {
			t.Errorf("counters: %+v", tr)
		}
	}
}

func TestProxy_WantsItsPassword(t *testing.T) {
	tg := newTarget(t, false)
	p := startProxy(t, ProxyConfig{Targets: []string{tg.URL}})
	resp, err := through(p, "wrong").Get(tg.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired || tg.count() != 0 {
		t.Errorf("status %s, %d requests forwarded", resp.Status, tg.count())
	}
}

// Another name in the Host header selects another site on the same machine.
func TestProxy_FixesTheHostHeader(t *testing.T) {
	tg := newTarget(t, true)
	p := startProxy(t, ProxyConfig{Targets: []string{tg.URL}})
	req, _ := http.NewRequest("GET", tg.URL+"/", nil)
	req.Host = "other-tenant.test"
	resp, err := through(p, p.password).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := tg.reqs[0].Host; got != tg.Listener.Addr().String() {
		t.Errorf("Host = %q", got)
	}
}

func TestProxy_CarriesTheScansIdentity(t *testing.T) {
	tg := newTarget(t, false)
	client := vigilhttp.NewClient().WithUserAgent("scan-agent").WithCookies("session=mine").WithHeaders(map[string]string{"X-Research-Id": "7"})
	p := startProxy(t, ProxyConfig{Client: client, Targets: []string{tg.URL}})
	req, _ := http.NewRequest("GET", tg.URL+"/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Cookie", "session=visitor; theme=dark")
	resp, err := through(p, p.password).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	h := tg.reqs[0].Header
	if h.Get("User-Agent") != "scan-agent" || h.Get("X-Research-Id") != "7" || h.Get("Cookie") != "session=mine; theme=dark" {
		t.Errorf("headers: %v", h)
	}
	if h.Get("Proxy-Authorization") != "" {
		t.Error("the proxy password was sent to the target")
	}
}

func TestProxy_UsesTheUpstreamProxy(t *testing.T) {
	var got []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.String())
	}))
	defer upstream.Close()
	p := startProxy(t, ProxyConfig{Client: vigilhttp.NewClient().WithProxy(upstream.URL), Targets: []string{"http://name-only-the-proxy-knows.test/"}})
	resp, err := through(p, p.password).Get("http://name-only-the-proxy-knows.test/a")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || len(got) != 1 || got[0] != "http://name-only-the-proxy-knows.test/a" {
		t.Errorf("%s, upstream saw %v", resp.Status, got)
	}
}

func TestProxy_LimitsTheRate(t *testing.T) {
	tg := newTarget(t, false)
	p := startProxy(t, ProxyConfig{Targets: []string{tg.URL}, RatePerSec: 20})
	c := through(p, p.password)
	start := time.Now()
	for range 6 {
		resp, err := c.Get(tg.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if d := time.Since(start); d < 240*time.Millisecond {
		t.Errorf("6 requests at 20/s took %s", d)
	}
}

func TestProxy_StopsWithTheScan(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	p, err := StartProxy(ctx, ProxyConfig{Client: vigilhttp.NewClient(), Targets: []string{"http://a.test/"}, Methods: []string{"GET"}})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	for range 50 {
		conn, err := net.Dial("tcp", p.listener.Addr().String())
		if err != nil {
			return
		}
		conn.Close()
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("still listening after the scan ended")
}

func TestPinnedDialer(t *testing.T) {
	answers := map[string][]string{
		"public.test":        {"93.184.216.34"},
		"intranet.test":      {"10.0.0.5"},
		"sub.wild.test":      {"10.0.0.5"},
		"mixed.wild.test":    {"93.184.216.34", "127.0.0.1"},
		"mapped.wild.test":   {"::ffff:10.0.0.1"},
		"cgnat.wild.test":    {"100.64.0.1"},
		"good.wild.test":     {"93.184.216.35"},
		"metadata.test":      {"169.254.169.254"},
		"unspecified.test":   {"0.0.0.0"},
		"v6-link-local.test": {"fe80::1"},
	}
	d := newPinnedDialer([]string{"public.test", "intranet.test", "metadata.test", "unspecified.test", "v6-link-local.test"})
	d.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range answers[host] {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	for host, allowed := range map[string]bool{
		"public.test": true, "intranet.test": true, "good.wild.test": true,
		"sub.wild.test": false, "mixed.wild.test": false, "mapped.wild.test": false, "cgnat.wild.test": false,
		"metadata.test": false, "unspecified.test": false, "v6-link-local.test": false, "127.0.0.1": false,
	} {
		_, err := d.addresses(t.Context(), host)
		if allowed != (err == nil) || (err != nil && !errors.Is(err, errAddress)) {
			t.Errorf("%s: %v", host, err)
		}
	}
	// The name now points at this machine; the scan keeps the first answer.
	answers["public.test"] = []string{"127.0.0.1"}
	got, err := d.addresses(t.Context(), "PUBLIC.test")
	if err != nil || len(got) != 1 || got[0].String() != "93.184.216.34" {
		t.Errorf("rebinding followed: %v %v", got, err)
	}
}

func TestGuard_ScopeHostsBeyondTheTargets(t *testing.T) {
	sc, err := scope.New([]string{"a.test", "*.b.test"}, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	g, err := newGuard(sc, []string{"https://a.test:8443/"}, []string{"GET"}, false)
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"a.test:8443": true, "a.test:443": true, "a.test:22": false,
		"x.b.test:443": true, "x.b.test:8080": false, "c.test:443": false, "a.test.evil:443": false,
	} {
		host, port, _ := net.SplitHostPort(addr)
		if g.hostAllowed(host, port) != want {
			t.Errorf("%s: want %v", addr, want)
		}
	}
	if named := strings.Join(g.named(), ","); strings.Contains(named, "b.test") {
		t.Errorf("a wildcard counts as a named host: %s", named)
	}
}
