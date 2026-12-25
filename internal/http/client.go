package http

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/scope"
)

// DefaultTimeout is the default request timeout.
const DefaultTimeout = 30 * time.Second

// ErrOutOfScope is returned by Do when a request URL is blocked by the client's
// scope policy. Callers treat it as "not tested", never as a negative result.
var ErrOutOfScope = errors.New("request blocked: out of scope")

// MaxResponseBodySize limits response body reads to 10MB to prevent OOM.
const MaxResponseBodySize = 10 * 1024 * 1024

// RawExchangeBodyLimit caps the response body kept in Response.RawResponse (the
// Burp-style evidence dump). The full body still lives in Response.Body for
// detector logic; the raw dump is for human display, so 16KB is plenty.
const RawExchangeBodyLimit = 16 * 1024

// Request represents an HTTP request.
type Request struct {
	Method      string
	URL         string
	Headers     map[string]string
	Body        string
	ContentType string
}

// Response represents an HTTP response.
type Response struct {
	StatusCode    int
	Status        string
	Headers       map[string]string
	Body          string
	ContentType   string
	ContentLength int64
	URL           string
	Duration      time.Duration
	// RawHeaders preserves multi-value headers (notably Set-Cookie, where
	// comma-joining the Headers map loses the per-cookie boundary because
	// commas legally appear inside Expires= attributes).
	RawHeaders http.Header
	// OriginalValue holds the original parameter value before payload injection.
	// Set by SendPayload for baseline comparison in detectors.
	OriginalValue string
	// WAFBlocked is true when the response looks like a WAF block page.
	WAFBlocked bool
	// RawRequest and RawResponse hold the real wire-format HTTP exchange —
	// the actual request line, every header (User-Agent, Cookie, Content-Type,
	// custom headers) and body that went on the wire, and the response status
	// line, every response header (including multi-value Set-Cookie) and the
	// body. Detectors attach these to findings via Finding.WithExchange so the
	// UI shows a faithful Burp-proxy-history view instead of a synthetic stub.
	// The response body is capped at RawExchangeBodyLimit to bound memory.
	RawRequest  string
	RawResponse string
}

// Client is an HTTP client for security testing.
type Client struct {
	httpClient      *http.Client
	headers         map[string]string
	cookies         string
	proxyURL        string
	timeout         time.Duration
	followRedirects bool
	userAgent       string
	insecure        bool
	scope           *scope.Scope
	throttle        *throttle
	cookieSrc       func() string
	headerSrc       func() map[string]string
	dial            DialFunc // nil means loopbackDialContext
	mu              sync.Mutex

	// paramOverride, when set, makes SendPayload route through
	// SendPayloadAt so every detector transparently injects at the right
	// location (JSON body, path segment, header, XML body) without
	// changing its own signature. Set via ForParam; each Clone inherits it.
	paramOverride *core.Parameter

	// siblingParams holds other body params from the same endpoint. When
	// SendPayloadInJSON builds the JSON body, it includes these with
	// default values so endpoints that require multiple fields (e.g.
	// {"username":"PAYLOAD","password":"test"}) reach the SQL/logic layer
	// instead of returning a 400 "missing field" error.
	siblingParams []core.Parameter

	// WAF / resilience counters (atomic, safe for concurrent reads).
	wafBlocks       int32 // consecutive WAF-block responses
	connErrors      int32 // consecutive connection-level failures
	lockoutDetected int32 // 1 when account lockout is suspected

	// wafWarnOnce ensures the WAF-block stderr warning fires only once.
	wafWarnOnce sync.Once

	// health counts answered and failed requests per host; shared by clones.
	health *healthTracker

	// recorder, when set, captures the real request/response dump per URL so
	// findings without their own attached exchange can be backfilled with the
	// genuine wire traffic. Shared across Clones (pointer copied, not deep).
	recorder *exchangeRecorder
}

// EnableExchangeRecording turns on per-URL capture of the real HTTP exchange,
// keeping at most max entries (<=0 uses a sane default). Call once on the
// scan's root client; Clones share the same store. Used to backfill Burp-style
// evidence onto findings whose detector attached none.
func (c *Client) EnableExchangeRecording(max int) {
	c.recorder = newExchangeRecorder(max)
}

// RecordedExchange returns the real request/response dump captured for url, if
// exchange recording is enabled and url was fetched.
func (c *Client) RecordedExchange(url string) (request, response string, ok bool) {
	return c.recorder.lookup(url)
}

// NewClient creates a new HTTP client.
func NewClient() *Client {
	c := &Client{
		headers:         make(map[string]string),
		timeout:         DefaultTimeout,
		followRedirects: true,
		userAgent:       "vigil/1.0",
		health:          newHealthTracker(),
	}
	c.buildHTTPClient()
	return c
}

// sleepCtx waits for d or until ctx is cancelled, returning ctx.Err() if it
// was cancelled first. Backoffs and cooldowns use it so a cancelled scan
// aborts promptly instead of blocking a goroutine on a fixed timer.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// dialOne matches net.Dialer.DialContext; raceDials takes it so tests can
// inject a dialer without touching the network.
type dialOne func(ctx context.Context, network, addr string) (net.Conn, error)

// raceDials dials every addr concurrently and returns the first connection
// that succeeds, cancelling the slower dials. A dead or silently-dropping
// address never serializes the request behind its timeout. It always drains
// every dial so a redundant late winner is closed rather than leaked.
func raceDials(ctx context.Context, dial dialOne, network string, addrs []string) (net.Conn, error) {
	if len(addrs) == 0 {
		return nil, errors.New("no addresses to dial")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, len(addrs))
	for _, a := range addrs {
		go func(a string) {
			conn, err := dial(ctx, network, a)
			ch <- result{conn, err}
		}(a)
	}

	var winner net.Conn
	var lastErr error
	for range addrs {
		r := <-ch
		switch {
		case r.err != nil:
			lastErr = r.err
		case winner == nil:
			winner = r.conn
			cancel() // abort the slower dials
		default:
			r.conn.Close() // a redundant late success
		}
	}
	if winner != nil {
		return winner, nil
	}
	return nil, lastErr
}

// loopbackDialTimeout bounds each loopback connect attempt. A live loopback
// connects in well under a millisecond, so this only caps a dead address
// family whose SYN is silently dropped (common for ::1 on WSL2) — without it
// such a dial blocks until the OS connect timeout when no sibling succeeds.
const loopbackDialTimeout = 2 * time.Second

// retryBackoff is the pause before retrying a transient request failure, and
// wafCooldown the pause after repeated WAF blocks. Both are ctx-aware (see
// sleepCtx) so a cancelled scan never blocks on them.
const (
	retryBackoff = 1 * time.Second
	wafCooldown  = 5 * time.Second
)

// loopbackDialContext resolves a loopback request by racing IPv6 (::1) against
// IPv4 (127.0.0.1). On WSL2 with Docker Desktop a container may bind only
// [::]:port while a plain server binds only 127.0.0.1:port; whichever is live
// wins immediately, so a dead address family never costs a multi-second stall.
func loopbackDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || (host != "127.0.0.1" && host != "localhost") {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	dial := (&net.Dialer{Timeout: loopbackDialTimeout}).DialContext
	return raceDials(ctx, dial, network, []string{
		net.JoinHostPort("::1", port),
		net.JoinHostPort("127.0.0.1", port),
	})
}

// buildHTTPClient constructs the underlying http.Client.
func (c *Client) buildHTTPClient() {
	dial := c.dial
	if dial == nil {
		dial = loopbackDialContext
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: c.insecure,
		},
		DialContext:         dial,
		MaxIdleConns:        100,
		MaxConnsPerHost:     20,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     90 * time.Second,
	}

	// Set proxy if configured. With an invalid proxy URL every request fails:
	// going direct would send traffic past the proxy the operator asked for.
	if proxy, err := resolveProxy(c.proxyURL); err != nil {
		transport.Proxy = invalidProxy(err)
	} else if proxy != nil {
		transport.Proxy = http.ProxyURL(proxy)
	}

	c.httpClient = &http.Client{
		Transport: transport,
		Timeout:   c.timeout,
	}

	// A followed redirect is a request of its own, so it takes a slot of the
	// rate limit too.
	c.httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := c.redirectPolicy(req, via); err != nil {
			return err
		}
		return c.pace(req.Context())
	}
}

// redirectPolicy decides whether a redirect is followed. It reads
// followRedirects and scope at redirect time, so a scope attached later via
// WithScope takes effect without rebuilding the client. An out-of-scope
// redirect is not followed (the 3xx response is returned).
func (c *Client) redirectPolicy(req *http.Request, via []*http.Request) error {
	c.mu.Lock()
	follow := c.followRedirects
	sc := c.scope
	c.mu.Unlock()

	if !follow {
		return http.ErrUseLastResponse
	}
	if sc != nil && !sc.InScope(req.URL.String()) {
		return http.ErrUseLastResponse
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

// resolveProxy parses the configured proxy URL. It returns (nil, nil) when no
// proxy is configured, and a descriptive error when the URL is malformed or
// missing a scheme/host so callers can surface it instead of silently
// proceeding without a proxy.
func resolveProxy(proxyURL string) (*url.URL, error) {
	if proxyURL == "" {
		return nil, nil
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL %q: %w", proxyURL, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL %q: missing scheme or host", proxyURL)
	}
	return u, nil
}

// Clone creates a deep copy of the client, safe for concurrent modification.
// Get performs a GET request.
func (c *Client) Get(ctx context.Context, url string) (*Response, error) {
	return c.Do(ctx, &Request{
		Method: http.MethodGet,
		URL:    url,
	})
}

// Post performs a POST request with form data.
func (c *Client) Post(ctx context.Context, url, body string) (*Response, error) {
	return c.Do(ctx, &Request{
		Method:      http.MethodPost,
		URL:         url,
		Body:        body,
		ContentType: "application/x-www-form-urlencoded",
	})
}

// PostJSON performs a POST request with JSON body.
func (c *Client) PostJSON(ctx context.Context, url, jsonBody string) (*Response, error) {
	return c.Do(ctx, &Request{
		Method:      http.MethodPost,
		URL:         url,
		Body:        jsonBody,
		ContentType: "application/json",
	})
}

// Do performs an HTTP request.
func (c *Client) Do(ctx context.Context, req *Request) (*Response, error) {
	if err := c.Allow(ctx, req.URL); err != nil {
		return nil, err
	}
	// From here on count only rate-limit waits inside the exchange (redirect
	// hops, the retry), so Duration can leave them out.
	ctx, waited := TrackWait(ctx)
	c.ensureClient()
	start := time.Now()

	// Build HTTP request
	var bodyReader io.Reader
	if req.Body != "" {
		bodyReader = strings.NewReader(req.Body)
	}

	httpReq, err := http.NewRequestWithContext(ctx, req.Method, req.URL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Set default headers
	httpReq.Header.Set("User-Agent", c.userAgent)

	// Set custom headers
	for k, v := range c.headers {
		httpReq.Header.Set(k, v)
	}

	// Live headers (a refreshed bearer token or CSRF token) override the
	// static ones so a mid-scan refresh reaches every client sharing the source.
	if c.headerSrc != nil {
		for k, v := range c.headerSrc() {
			httpReq.Header.Set(k, v)
		}
	}

	// Set request-specific headers
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}

	// Set content type
	if req.ContentType != "" {
		httpReq.Header.Set("Content-Type", req.ContentType)
	}

	if cookie := c.currentCookie(); cookie != "" {
		httpReq.Header.Set("Cookie", cookie)
	}

	// Capture the real raw request (full wire format: request line + every
	// header + body) before sending. DumpRequestOut buffers and restores the
	// body via GetBody, so the request can still be sent afterwards. On the
	// retry path the headers are copied verbatim, so this dump stays accurate.
	var rawRequest string
	if dump, derr := httputil.DumpRequestOut(httpReq, req.Body != ""); derr == nil {
		rawRequest = string(dump)
	}

	if err := checkHeaders(httpReq.Header); err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}

	// Execute the request, with one retry on transient failures when repeating
	// it cannot change state twice.
	httpResp, err := c.httpClient.Do(httpReq)
	if (err != nil || isGatewayError(httpResp.StatusCode)) && isRepeatable(req.Method) && ctx.Err() == nil {
		if err == nil {
			httpResp.Body.Close()
		}
		atomic.AddInt32(&c.connErrors, 1)
		if serr := sleepCtx(ctx, retryBackoff); serr != nil {
			return nil, serr
		}
		addWait(ctx, retryBackoff)
		if perr := c.pace(ctx); perr != nil {
			return nil, perr
		}
		again := httpReq.Clone(ctx)
		if req.Body != "" {
			again.Body = io.NopCloser(strings.NewReader(req.Body))
		}
		httpResp, err = c.httpClient.Do(again)
	}
	// A response next to an error means the host answered (too many redirects).
	c.health.record(ctx, httpReq.URL.Host, err == nil || httpResp != nil)
	if err != nil {
		n := atomic.AddInt32(&c.connErrors, 1)
		if n >= 20 {
			fmt.Fprintf(os.Stderr, "[!] Target appears down — %d consecutive connection failures\n", n)
		}
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer httpResp.Body.Close()

	// Read response body with size limit to prevent OOM on large responses
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, MaxResponseBodySize))
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	// Build response
	response := &Response{
		StatusCode:    httpResp.StatusCode,
		Status:        httpResp.Status,
		Headers:       make(map[string]string),
		Body:          string(body),
		ContentType:   httpResp.Header.Get("Content-Type"),
		ContentLength: httpResp.ContentLength,
		URL:           httpResp.Request.URL.String(),
		Duration:      time.Since(start) - waited(),
		RawHeaders:    httpResp.Header.Clone(),
	}

	// Copy headers (join multi-value headers with comma per RFC 7230)
	for k, vals := range httpResp.Header {
		response.Headers[k] = strings.Join(vals, ", ")
	}

	// Attach the real wire-format exchange for Burp-style evidence. The request
	// was dumped before sending; the response is reconstructed from the actual
	// status line, every header (preserving multi-value Set-Cookie via
	// http.Header.Write), and the body we just read (capped for display).
	response.RawRequest = rawRequest
	response.RawResponse = buildRawResponse(httpResp, body)

	// Record the exchange keyed by the requested URL so findings whose detector
	// attached no proof (header/cookie/CSP/exposure checks) can be backfilled
	// with this real traffic. Keyed by req.URL — the exact target a detector
	// scans — so a baseline GET is retrievable by the finding's URL.
	c.recorder.record(req.URL, response.RawRequest, response.RawResponse)

	// --- WAF-block detection ---
	if isWAFBlock(response) {
		response.WAFBlocked = true
		n := atomic.AddInt32(&c.wafBlocks, 1)
		if n >= 10 {
			c.wafWarnOnce.Do(func() {
				fmt.Fprintf(os.Stderr, "[!] WAF blocking detected — %d consecutive blocks; consider reducing --rate\n", n)
			})
		}
		if n >= 3 {
			// Cooldown before returning the (already-built) response; abort
			// early if the scan is cancelled rather than blocking the timer.
			_ = sleepCtx(ctx, wafCooldown)
		}
	} else {
		atomic.StoreInt32(&c.wafBlocks, 0)
	}

	// --- Connection-error tracking (reset on success) ---
	atomic.StoreInt32(&c.connErrors, 0)

	// --- Account-lockout detection ---
	if isLoginURL(req.URL) && isLockoutResponse(response) {
		if atomic.CompareAndSwapInt32(&c.lockoutDetected, 0, 1) {
			fmt.Fprintf(os.Stderr, "[!] Possible account lockout detected at %s\n", req.URL)
		}
	}

	return response, nil
}

// isGatewayError reports a 502-504, which often passes on a second try.
func isGatewayError(status int) bool {
	return status >= 502 && status <= 504
}

// isRepeatable reports whether sending the request twice is safe. A POST that
// timed out at the gateway may still have been processed.
func isRepeatable(method string) bool {
	switch strings.ToUpper(method) {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

// buildRawResponse reconstructs the wire-format HTTP response — status line,
// all headers (including every Set-Cookie via http.Header.Write), a blank line,
// then the body (capped at RawExchangeBodyLimit for display). The body passed
// in is the already-read, size-limited body so we never re-read the stream.
func buildRawResponse(resp *http.Response, body []byte) string {
	var b strings.Builder
	proto := resp.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	fmt.Fprintf(&b, "%s %s\r\n", proto, resp.Status)
	// http.Header.Write emits each header as "Key: value\r\n", one line per
	// value, so multi-value headers such as Set-Cookie are preserved intact.
	_ = resp.Header.Write(&b)
	b.WriteString("\r\n")
	if len(body) > RawExchangeBodyLimit {
		b.Write(body[:RawExchangeBodyLimit])
		fmt.Fprintf(&b, "\r\n\r\n[... %d more bytes truncated ...]", len(body)-RawExchangeBodyLimit)
	} else {
		b.Write(body)
	}
	return b.String()
}
