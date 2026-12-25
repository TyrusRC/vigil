package zap

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	vigilhttp "github.com/TyrusRC/vigil/internal/http"
	"github.com/TyrusRC/vigil/internal/scope"
)

const (
	proxyRealm = "vigil"
	proxyUser  = "vigil"
	// maxExchangeBody caps what is passed on in either direction.
	maxExchangeBody = 5 << 20
)

// ProxyConfig configures a Proxy.
type ProxyConfig struct {
	// Client sends the requests that pass. It brings the scan's identity
	// (headers, cookies, User-Agent), its shared rate limit, TLS posture and its
	// upstream proxy, if any.
	Client *vigilhttp.Client
	Scope  *scope.Scope
	// Targets are the URLs being scanned; their hosts are authorised.
	Targets []string
	Methods []string
	// RatePerSec additionally limits the traffic of this proxy.
	RatePerSec float64
	// AllowDestructive drops the built-in refusal of delete, logout, etc. links.
	AllowDestructive bool
}

// Proxy is the only way out for ZAP. It listens on loopback, wants a password,
// and ends TLS itself, so its rules see the path and method of HTTPS requests
// too. A refused request gets no answer: an error page would be scanned as if
// the target had sent it.
type Proxy struct {
	guard     *guard
	client    *vigilhttp.Client
	transport http.RoundTripper
	anonymous http.RoundTripper // without the operator's credentials
	limiter   *rate.Limiter
	password  string
	// token is the User-Agent of vigil's ZAP. ZAP's port is also a forward proxy
	// for every program on this machine, which cannot be turned off. What comes
	// in there keeps its own User-Agent and has the proxy password added by ZAP,
	// so the password alone does not say who asks. The token does: it is known
	// only to ZAP, and never leaves this proxy.
	token    string
	listener net.Listener
	server   *http.Server
	cancel   context.CancelFunc

	key   *ecdsa.PrivateKey
	mu    sync.Mutex
	certs map[string]*tls.Certificate
	stats Traffic
	probe string // host whose requests only prove that ZAP uses the proxy

	probed atomic.Bool
}

// Traffic counts what the proxy did.
type Traffic struct {
	Forwarded int
	Failed    int // passed the rules, but the target did not answer
	Refused   map[string]int
}

// StartProxy starts a Proxy that runs until ctx ends or Close is called.
func StartProxy(ctx context.Context, cfg ProxyConfig) (*Proxy, error) {
	g, err := newGuard(cfg.Scope, cfg.Targets, cfg.Methods, cfg.AllowDestructive)
	if err != nil {
		return nil, err
	}
	client := cfg.Client.Clone()
	if client.Snapshot().ProxyURL == "" { // else the upstream proxy resolves names
		client.WithDialer(newPinnedDialer(g.named()).dial)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	p := &Proxy{
		guard:     g,
		client:    client,
		transport: client.StdClient().Transport,
		anonymous: client.AnonymousStdClient().Transport,
		token:     "vigil-" + randomHex(),
		limiter:   rate.NewLimiter(rate.Inf, 1),
		password:  randomHex(),
		key:       key,
		certs:     map[string]*tls.Certificate{},
		stats:     Traffic{Refused: map[string]int{}},
		probe:     randomHex() + ".invalid",
	}
	if cfg.RatePerSec > 0 {
		p.limiter = rate.NewLimiter(rate.Limit(cfg.RatePerSec), 1)
	}
	if p.listener, err = net.Listen("tcp4", "127.0.0.1:0"); err != nil {
		return nil, err
	}
	ctx, p.cancel = context.WithCancel(ctx)
	p.server = p.newServer(ctx, http.HandlerFunc(p.serve))
	go func() { _ = p.server.Serve(p.listener) }()
	context.AfterFunc(ctx, func() { _ = p.server.Close() })
	return p, nil
}

func (p *Proxy) newServer(ctx context.Context, h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){}, // HTTP/1.1 only
	}
}

// Close stops the proxy and cuts its connections.
func (p *Proxy) Close() { p.cancel(); _ = p.server.Close() }

func (p *Proxy) port() int { return p.listener.Addr().(*net.TCPAddr).Port }

// Traffic returns the counters so far.
func (p *Proxy) Traffic() Traffic {
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.stats
	t.Refused = map[string]int{}
	for k, n := range p.stats.Refused {
		t.Refused[k] = n
	}
	return t
}

func (p *Proxy) refuse(reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stats.Refused[reason]++
}

func (p *Proxy) authorised(r *http.Request) bool {
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(proxyUser+":"+p.password))
	return subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), []byte(want)) == 1
}

func (p *Proxy) serve(w http.ResponseWriter, r *http.Request) {
	if !p.authorised(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="`+proxyRealm+`"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	if r.Method == http.MethodConnect {
		p.tunnel(w, r)
		return
	}
	if r.URL.Hostname() == p.probe && p.fromZAP(r) {
		p.probed.Store(true)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		p.refuse(refusedHost)
		panic(http.ErrAbortHandler)
	}
	p.forward(w, r, r.URL)
}

// tunnel answers a CONNECT by speaking TLS with ZAP itself.
func (p *Proxy) tunnel(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil || !p.guard.hostAllowed("https", host, port) {
		p.refuse(refusedHost)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	authority := net.JoinHostPort(host, port)
	if port == "443" {
		authority = strings.TrimSuffix(authority, ":443")
	}
	cert, err := p.certificate(host)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	ctx := r.Context()
	conn, _, err := hijacker.Hijack()
	if err != nil {
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})
	inner := p.newServer(ctx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The tunnel's authority counts, not the Host header: another name on
		// the same machine is another target.
		u := *r.URL
		u.Scheme, u.Host, u.User = "https", authority, nil
		p.forward(w, r, &u)
	}))
	l := newOneConnListener(tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{"http/1.1"}}))
	inner.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed || s == http.StateHijacked {
			l.Close()
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = inner.Close() })
	defer stop()
	_ = inner.Serve(l)
}

var hopByHop = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// fromZAP reports whether ZAP made the request itself, see token.
func (p *Proxy) fromZAP(r *http.Request) bool {
	agents := r.Header.Values("User-Agent")
	return len(agents) == 1 && subtle.ConstantTimeCompare([]byte(agents[0]), []byte(p.token)) == 1
}

// forward sends one request to u if the rules allow it.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, u *url.URL) {
	if !p.fromZAP(r) {
		p.refuse(refusedSender)
		panic(http.ErrAbortHandler)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxExchangeBody+1))
	if err != nil || len(body) > maxExchangeBody {
		panic(http.ErrAbortHandler)
	}
	if reason := p.guard.check(r, u, body); reason != "" {
		p.refuse(reason)
		panic(http.ErrAbortHandler)
	}
	if p.limiter.Wait(r.Context()) != nil {
		panic(http.ErrAbortHandler)
	}
	target := *u
	target.User, target.Fragment = nil, ""
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), bytes.NewReader(body))
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	out.Header = r.Header.Clone()
	for _, h := range hopByHop {
		out.Header.Del(h)
	}
	transport := p.transport
	if p.guard.isOrigin(&target) {
		p.identify(out)
	} else {
		transport = p.anonymous
		anonymise(out)
	}

	resp, err := transport.RoundTrip(out)
	if err != nil {
		if errors.Is(err, errAddress) {
			p.refuse(refusedAddress)
		} else if r.Context().Err() == nil {
			p.count(func(t *Traffic) { t.Failed++ })
		}
		panic(http.ErrAbortHandler)
	}
	defer resp.Body.Close()
	p.count(func(t *Traffic) { t.Forwarded++ })
	// An endless or cut-off body still has a beginning worth scanning.
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxExchangeBody))
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	for _, h := range hopByHop {
		w.Header().Del(h)
	}
	if r.Method != http.MethodHead {
		w.Header().Set("Content-Length", strconv.Itoa(len(answer)))
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(answer)
}

func (p *Proxy) count(change func(*Traffic)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change(&p.stats)
}

// identify makes room for the scan's own identity, which the client adds to
// whatever is not set: ZAP must neither replace the User-Agent the operator
// chose nor swap the configured session for one it was handed as a visitor.
func (p *Proxy) identify(out *http.Request) {
	out.Header.Del("User-Agent")
	own := out.Cookies()
	out.Header.Del("Cookie")
	if len(own) == 0 {
		return
	}
	configured := p.client.IdentityCookie()
	names := map[string]bool{}
	for _, c := range (&http.Request{Header: http.Header{"Cookie": {configured}}}).Cookies() {
		names[c.Name] = true
	}
	merged := configured
	for _, c := range own {
		if names[c.Name] {
			continue
		}
		if merged != "" {
			merged += "; "
		}
		merged += c.Name + "=" + c.Value
	}
	out.Header.Set("Cookie", merged)
}

// anonymise removes what ZAP may have learned from the operator's session, such
// as a renewed session cookie, before a request goes to another origin.
func anonymise(out *http.Request) {
	out.Header.Del("User-Agent")
	out.Header.Del("Referer")
	for name := range out.Header {
		if vigilhttp.IsCredentialHeader(name) {
			out.Header.Del(name)
		}
	}
}

// certificate returns a throwaway certificate for host. ZAP does not verify it;
// the client verifies the target's own.
func (p *Proxy) certificate(host string) (*tls.Certificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c := p.certs[host]; c != nil {
		return c, nil
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "vigil scan proxy"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
	}
	if ip := net.ParseIP(host); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &p.key.PublicKey, p.key)
	if err != nil {
		return nil, err
	}
	p.certs[host] = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: p.key}
	return p.certs[host], nil
}

func randomHex() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b) // never fails
	return hex.EncodeToString(b)
}

// oneConnListener hands out one connection, then blocks until it is closed.
type oneConnListener struct {
	conn chan net.Conn
	addr net.Addr
	done chan struct{}
	once sync.Once
}

func newOneConnListener(c net.Conn) *oneConnListener {
	l := &oneConnListener{conn: make(chan net.Conn, 1), addr: c.LocalAddr(), done: make(chan struct{})}
	l.conn <- c
	return l
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conn:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *oneConnListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *oneConnListener) Addr() net.Addr { return l.addr }
