// guard.go — the checks every outbound request passes (scope, machine load,
// rate limit) and StdClient, which applies them to detectors written against
// net/http instead of this package's Client.
package http

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/TyrusRC/vigil/internal/loadguard"
)

type waitKey struct{}

// TrackWait returns a context that sums the time requests made with it spend
// queued behind the rate limit, and a function reading that sum. Time-based
// detectors subtract it, so a busy queue is not mistaken for a slow server.
func TrackWait(ctx context.Context) (context.Context, func() time.Duration) {
	total := new(atomic.Int64)
	return context.WithValue(ctx, waitKey{}, total), func() time.Duration { return time.Duration(total.Load()) }
}

func addWait(ctx context.Context, d time.Duration) {
	if total, ok := ctx.Value(waitKey{}).(*atomic.Int64); ok {
		total.Add(int64(d))
	}
}

// Allow applies the client's scope, load guard and rate limit to one request
// for rawURL. Do and StdClient call it themselves; detectors that open raw
// sockets must call it before dialling.
func (c *Client) Allow(ctx context.Context, rawURL string) error {
	if c.scope != nil && !c.scope.InScope(rawURL) {
		return fmt.Errorf("%w: %s", ErrOutOfScope, rawURL)
	}
	return c.pace(ctx)
}

// pace waits for a request slot and records the wait on ctx.
func (c *Client) pace(ctx context.Context) error {
	start := time.Now()
	defer func() { addWait(ctx, time.Since(start)) }()
	// Yield while the machine is overloaded (no-op unless loadguard.Start ran).
	if err := loadguard.Wait(ctx); err != nil {
		return err
	}
	return c.throttle.wait(ctx)
}

// ValidateProxy reports whether proxyURL can be used as a proxy. Empty means
// no proxy and is valid.
func ValidateProxy(proxyURL string) error {
	_, err := resolveProxy(proxyURL)
	return err
}

// Anonymous returns a clone that keeps the scope, rate limit, proxy, TLS
// posture, User-Agent and plain headers but carries no credentials.
func (c *Client) Anonymous() *Client {
	a := c.Clone()
	a.cookies = ""
	a.cookieSrc = nil
	a.headerSrc = nil
	for k := range a.headers {
		if IsCredentialHeader(k) {
			delete(a.headers, k)
		}
	}
	return a
}

var credentialWords = []string{"auth", "token", "cookie", "session", "secret", "password", "passwd", "credential", "csrf", "xsrf", "api-key", "apikey", "access-key", "private-key", "signature", "jwt"}

// notCredentials are headers whose name matches credentialWords but whose value
// is public and useful as evidence.
var notCredentials = map[string]bool{"www-authenticate": true, "proxy-authenticate": true, ":authority": true}

// IsCredentialHeader reports whether a header with this name normally carries a
// secret (Cookie, Authorization, X-Api-Key, X-CSRF-Token, ...).
func IsCredentialHeader(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if notCredentials[n] {
		return false
	}
	n = strings.ReplaceAll(n, "_", "-")
	for _, w := range credentialWords {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

// StdClient returns a net/http client backed by c: every request, including
// each redirect hop, passes c's scope and rate limit and carries its proxy, TLS
// posture, User-Agent, headers and cookies. It reads c's settings per request,
// so it can be created before they are applied. Headers a detector sets itself
// win over the configured ones.
//
// The client has no Timeout of its own: the per-request timeout starts when the
// request leaves the rate-limit queue.
func (c *Client) StdClient() *http.Client { return c.stdClient(false) }

// AnonymousStdClient is StdClient without the configured credentials, for
// checks on what the server sends to a new visitor (for example its cookies).
func (c *Client) AnonymousStdClient() *http.Client { return c.stdClient(true) }

func (c *Client) stdClient(anonymous bool) *http.Client {
	return &http.Client{
		Transport: guardedTransport{c, anonymous},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return c.redirectPolicy(req, via)
		},
	}
}

type guardedTransport struct {
	c         *Client
	anonymous bool
}

func (g guardedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c := g.c
	if err := c.Allow(req.Context(), req.URL.String()); err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	transport, timeout := c.currentTransport()

	ctx, cancel := req.Context(), context.CancelFunc(func() {})
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
	}
	out := req.Clone(ctx)
	c.identify(out, g.anonymous || isCrossHostHop(req))
	if err := checkHeaders(out.Header); err != nil {
		cancel()
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}

	resp, err := transport.RoundTrip(out)
	c.health.record(req.Context(), req.URL.Host, err == nil)
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = cancelOnClose{resp.Body, cancel}
	return resp, nil
}

// IdentityCookie returns the Cookie header a request without one of its own
// gets: from live headers, else the static headers, else the cookie setting.
func (c *Client) IdentityCookie() string {
	req := &http.Request{Header: http.Header{}}
	c.identify(req, false)
	return req.Header.Get("Cookie")
}

// identify adds the configured identity to a request, keeping what the caller
// already set. Without credentials only the User-Agent and plain headers are
// added.
func (c *Client) identify(req *http.Request, withoutCredentials bool) {
	set := func(k, v string) {
		if withoutCredentials && IsCredentialHeader(k) {
			return
		}
		if _, exists := req.Header[http.CanonicalHeaderKey(k)]; !exists {
			req.Header.Set(k, v)
		}
	}
	// Live headers first: they win over the static ones.
	if c.headerSrc != nil {
		for k, v := range c.headerSrc() {
			set(k, v)
		}
	}
	for k, v := range c.headers {
		set(k, v)
	}
	set("User-Agent", c.userAgent)
	if cookie := c.currentCookie(); cookie != "" {
		set("Cookie", cookie)
	}
}

// currentCookie is the Cookie header value to send now. A live source (a
// re-authenticating session) wins over the static cookie.
func (c *Client) currentCookie() string {
	if c.cookieSrc != nil {
		if live := c.cookieSrc(); live != "" {
			return live
		}
	}
	return c.cookies
}

// CurrentCookie returns the Cookie header value the client would send now.
func (c *Client) CurrentCookie() string { return c.currentCookie() }

// currentTransport returns the transport and timeout built from the current
// settings.
func (c *Client) currentTransport() (http.RoundTripper, time.Duration) {
	c.ensureClient()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.httpClient == nil { // settings changed between the two locks
		c.buildHTTPClient()
	}
	return c.httpClient.Transport, c.timeout
}

// isCrossHostHop reports whether req follows a redirect that left the host the
// chain started on.
func isCrossHostHop(req *http.Request) bool {
	first := req
	for first.Response != nil && first.Response.Request != nil {
		first = first.Response.Request
	}
	return !strings.EqualFold(first.URL.Host, req.URL.Host)
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b cancelOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

// invalidProxy fails every request of a client whose proxy setting is unusable,
// so traffic never silently bypasses the proxy the operator asked for.
func invalidProxy(err error) func(*http.Request) (*url.URL, error) {
	return func(*http.Request) (*url.URL, error) { return nil, err }
}

// ErrInvalidHeader is returned for a header that cannot be put on the wire, such
// as a CRLF payload. Nothing is sent, so it says nothing about the host.
var ErrInvalidHeader = errors.New("header cannot be sent")

func checkHeaders(h http.Header) error {
	for name, values := range h {
		if !httpguts.ValidHeaderFieldName(name) {
			return fmt.Errorf("%w: invalid name %q", ErrInvalidHeader, name)
		}
		for _, v := range values {
			if !httpguts.ValidHeaderFieldValue(v) {
				return fmt.Errorf("%w: invalid value for %s", ErrInvalidHeader, name)
			}
		}
	}
	return nil
}

// PublicIdentity returns the User-Agent and the configured headers that carry no
// credentials: what makes the operator's traffic recognizable on any request.
func (c *Client) PublicIdentity() map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]string{}
	for k, v := range c.headers {
		if !IsCredentialHeader(k) && httpguts.ValidHeaderFieldName(k) && httpguts.ValidHeaderFieldValue(v) {
			out[http.CanonicalHeaderKey(k)] = v
		}
	}
	if httpguts.ValidHeaderFieldValue(c.userAgent) && c.userAgent != "" {
		out["User-Agent"] = c.userAgent
	}
	return out
}

type rawGuardKey struct{}

// ErrRawViaProxy is returned by GuardRaw when a proxy is configured: raw-socket
// probes cannot be sent through it, and must not go around it.
var ErrRawViaProxy = errors.New("raw-socket probe skipped: it cannot go through the configured proxy")

// WithRawGuard returns a context under which GuardRaw applies c's scope, rate
// limit and proxy rule to raw connections for rawURL. It lets detectors that
// hand-write bytes on a socket share the scan's limits without holding a Client.
//
// onProxySkip, when not nil, is called for each probe that did not run because
// of the proxy, so the scan can report it as missing.
func WithRawGuard(ctx context.Context, c *Client, rawURL string, onProxySkip func()) context.Context {
	return context.WithValue(ctx, rawGuardKey{}, rawGuard{c, rawURL, onProxySkip})
}

type rawGuard struct {
	client      *Client
	rawURL      string
	onProxySkip func()
}

// GuardRaw must be called before every raw dial to a target. It returns nil
// when no guard is attached (a detector used on its own).
func GuardRaw(ctx context.Context) error {
	guard, ok := ctx.Value(rawGuardKey{}).(rawGuard)
	if !ok {
		return nil
	}
	if guard.client.proxyURL != "" {
		if guard.onProxySkip != nil {
			guard.onProxySkip()
		}
		return ErrRawViaProxy
	}
	return guard.client.Allow(ctx, guard.rawURL)
}

// IdentifyRaw puts the scan's public identity (see PublicIdentity) into the head
// of a hand-written HTTP/1 request: it replaces the User-Agent line and adds the
// other headers after the Host line, unless the request already has them. The
// body, where a smuggled request may sit, is left alone.
func IdentifyRaw(ctx context.Context, request string) string {
	guard, ok := ctx.Value(rawGuardKey{}).(rawGuard)
	if !ok {
		return request
	}
	head, body, found := strings.Cut(request, "\r\n\r\n")
	if !found {
		return request
	}
	identity := guard.client.PublicIdentity()
	lines := strings.Split(head, "\r\n")
	host := 0
	for i, line := range lines[1:] {
		name, _, _ := strings.Cut(line, ":")
		name = http.CanonicalHeaderKey(strings.TrimSpace(name))
		switch name {
		case "Host":
			host = i + 1
		case "User-Agent":
			if ua := identity[name]; ua != "" {
				lines[i+1] = "User-Agent: " + ua
			}
		}
		delete(identity, name)
	}
	extra := make([]string, 0, len(identity))
	for k, v := range identity {
		extra = append(extra, k+": "+v)
	}
	sort.Strings(extra)
	lines = slices.Insert(lines, host+1, extra...)
	return strings.Join(lines, "\r\n") + "\r\n\r\n" + body
}

// GuardTunnel is GuardRaw for callers that tunnel through the proxy themselves
// and may dial another host than the target: addr is the host:port to reach.
func GuardTunnel(ctx context.Context, addr string) error {
	guard, ok := ctx.Value(rawGuardKey{}).(rawGuard)
	if !ok {
		return nil
	}
	return guard.client.Allow(ctx, "https://"+addr+"/")
}
