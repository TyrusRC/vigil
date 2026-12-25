package zap

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"

	"github.com/TyrusRC/vigil/internal/scope"
)

// Why the proxy refused a request.
const (
	refusedSender  = "sender"  // not from vigil's ZAP, see Proxy.token
	refusedHost    = "host"    // another scheme, host or port than the authorised ones
	refusedPath    = "path"    // excluded by the scope, or looks destructive
	refusedMethod  = "method"  // not allowed at this safety level
	refusedAddress = "address" // the host's address is not acceptable
	refusedUpgrade = "upgrade" // a protocol switch the proxy cannot inspect
)

// service is a scheme and port.
type service struct{ scheme, port string }

// guard decides which requests may leave.
type guard struct {
	scope  *scope.Scope
	others *scope.Scope // the hosts sc names; nil when it names none
	// targets lists the services of each target host.
	targets map[string]map[service]bool
	origins map[string]bool // of the targets, see originOf
	// services are those of all targets. Other hosts in scope are reachable on
	// the same ones.
	services map[service]bool
	// exact are the hosts sc names without a wildcard.
	exact            map[string]bool
	methods          map[string]bool
	allowDestructive bool
}

// newGuard authorises the origins of targets, plus the other hosts sc names.
func newGuard(sc *scope.Scope, targets []string, methods []string, allowDestructive bool) (*guard, error) {
	g := &guard{
		scope: sc, targets: map[string]map[service]bool{}, services: map[service]bool{}, origins: map[string]bool{},
		exact: map[string]bool{}, methods: map[string]bool{}, allowDestructive: allowDestructive,
	}
	for _, m := range methods {
		g.methods[m] = true
	}
	for _, t := range targets {
		u, err := url.Parse(t)
		if err != nil {
			return nil, err
		}
		g.origins[originOf(u)] = true
		host := strings.ToLower(u.Hostname())
		if g.targets[host] == nil {
			g.targets[host] = map[service]bool{}
		}
		s := service{strings.ToLower(u.Scheme), portOf(u)}
		allowed := []service{s}
		if s == (service{"http", "80"}) { // a site that moves its visitors to HTTPS
			allowed = append(allowed, service{"https", "443"})
		}
		for _, s := range allowed {
			g.targets[host][s] = true
			g.services[s] = true
		}
	}
	// Without a host list (--no-scope) the target hosts are still the only ones.
	if hosts := sc.Hosts(); len(hosts) > 0 {
		var err error
		if g.others, err = scope.New(hosts, nil, nil, false); err != nil {
			return nil, err
		}
		wildcard := false
		for _, h := range hosts { // "*.example.com" is followed by "example.com"
			isWildcard := strings.HasPrefix(h, "*.")
			if !isWildcard && !wildcard {
				g.exact[strings.ToLower(h)] = true
			}
			wildcard = isWildcard
		}
	}
	return g, nil
}

// named returns the hosts the operator wrote down, without wildcards.
func (g *guard) named() []string {
	var out []string
	for h := range g.targets {
		out = append(out, h)
	}
	for h := range g.exact {
		out = append(out, h)
	}
	return out
}

func portOf(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// hostAllowed checks scheme, host and port only, as for a CONNECT.
func (g *guard) hostAllowed(scheme, host, port string) bool {
	host = strings.ToLower(host)
	// A zone or an escape hides an address behind a name ("::1%25.example.com").
	if host == "" || strings.ContainsAny(host, "%/\\@[] ") {
		return false
	}
	s := service{strings.ToLower(scheme), port}
	if own, isTarget := g.targets[host]; isTarget {
		return own[s]
	}
	if !g.services[s] || g.others == nil {
		return false
	}
	// Only names can match a wildcard; an address has to be written down.
	if _, err := netip.ParseAddr(host); err == nil || strings.Contains(host, ":") {
		return g.exact[host]
	}
	return g.others.InScope("http://" + net.JoinHostPort(host, port) + "/")
}

// isOrigin reports whether u is on the scheme, host and port of a target. Only
// there may the operator's credentials go: a session must not reach a sibling
// host or travel unencrypted because a page links there.
func (g *guard) isOrigin(u *url.URL) bool {
	return g.origins[originOf(u)]
}

func originOf(u *url.URL) string {
	return strings.ToLower(u.Scheme) + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), portOf(u))
}

// check returns why a request is refused, or "".
func (g *guard) check(r *http.Request, u *url.URL, body []byte) string {
	switch {
	case !g.hostAllowed(u.Scheme, u.Hostname(), portOf(u)):
		return refusedHost
	case !g.methods[r.Method]:
		return refusedMethod
	case r.Header.Get("Upgrade") != "":
		return refusedUpgrade
	}
	// The server may decode and clean a path before it routes it, so the rules
	// must hold for what it can become as well.
	for _, form := range readings(u) {
		if !g.scope.InScope(form.String()) {
			return refusedPath
		}
		if !g.allowDestructive && isDestructive(form.Path) {
			return refusedPath
		}
	}
	if !g.allowDestructive && (isDestructive(u.RawQuery) || isDestructive(string(body))) {
		return refusedPath
	}
	return ""
}

// readings returns u as sent and as a server may understand it.
func readings(u *url.URL) []*url.URL {
	out := []*url.URL{u}
	p := u.Path
	for range 2 {
		clean := path.Clean("/" + strings.ReplaceAll(p, `\`, "/"))
		if strings.HasSuffix(p, "/") && clean != "/" {
			clean += "/"
		}
		out = append(out, &url.URL{Scheme: u.Scheme, Host: u.Host, Path: clean, RawQuery: u.RawQuery})
		again, err := url.PathUnescape(p)
		if err != nil || again == p {
			break
		}
		p = again
	}
	return out
}
