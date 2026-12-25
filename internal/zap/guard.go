package zap

import (
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/TyrusRC/vigil/internal/scope"
)

// Why the proxy refused a request.
const (
	refusedHost    = "host"    // another host or port than the authorised ones
	refusedPath    = "path"    // excluded by the scope, or looks destructive
	refusedMethod  = "method"  // not allowed at this safety level
	refusedAddress = "address" // the host's address is not acceptable
	refusedUpgrade = "upgrade" // a protocol switch the proxy cannot inspect
)

// destructive matches paths and action parameters that end a session or destroy
// something when they are merely requested. It adds to the scan's own excludes:
// ZAP follows and attacks every link it finds.
var destructive = regexp.MustCompile(`(?i)(?:^|[/_.=&?;-])(?:delete|remove|destroy|purge|wipe|erase|uninstall|shutdown|deactivate|terminate|unsubscribe|log[_-]?out|log[_-]?off|sign[_-]?out|sign[_-]?off|(?:reset|drop)[_-]?(?:db|database|password|account|all))`)

// guard decides which requests may leave.
type guard struct {
	scope  *scope.Scope
	others *scope.Scope // the hosts sc names; nil when it names none
	// ports lists the allowed ports of each target host. Other hosts in scope
	// are reachable on 80 and 443.
	ports            map[string]map[string]bool
	methods          map[string]bool
	allowDestructive bool
}

// newGuard authorises the hosts of targets, plus whatever else sc names.
func newGuard(sc *scope.Scope, targets []string, methods []string, allowDestructive bool) (*guard, error) {
	g := &guard{scope: sc, ports: map[string]map[string]bool{}, methods: map[string]bool{}, allowDestructive: allowDestructive}
	for _, m := range methods {
		g.methods[m] = true
	}
	for _, t := range targets {
		u, err := url.Parse(t)
		if err != nil {
			return nil, err
		}
		host := strings.ToLower(u.Hostname())
		if g.ports[host] == nil {
			g.ports[host] = map[string]bool{"80": true, "443": true}
		}
		g.ports[host][portOf(u)] = true
	}
	// Without a host list (--no-scope) the target hosts are still the only ones.
	if named := sc.Hosts(); len(named) > 0 {
		var err error
		if g.others, err = scope.New(named, nil, nil, false); err != nil {
			return nil, err
		}
	}
	return g, nil
}

// named returns the hosts the operator wrote down, without wildcards.
func (g *guard) named() []string {
	var out []string
	for h := range g.ports {
		out = append(out, h)
	}
	wildcard := false
	for _, h := range g.scope.Hosts() {
		// Hosts lists "*.example.com" followed by "example.com".
		if strings.HasPrefix(h, "*.") {
			wildcard = true
			continue
		}
		if !wildcard {
			out = append(out, h)
		}
		wildcard = false
	}
	return out
}

func portOf(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// hostAllowed checks host and port only, for a CONNECT.
func (g *guard) hostAllowed(host, port string) bool {
	host = strings.ToLower(host)
	if ports, isTarget := g.ports[host]; isTarget {
		return ports[port]
	}
	return g.others != nil && (port == "80" || port == "443") && g.others.InScope("http://"+net.JoinHostPort(host, port)+"/")
}

// check returns why a request is refused, or "".
func (g *guard) check(r *http.Request, u *url.URL) string {
	switch {
	case !g.hostAllowed(u.Hostname(), portOf(u)):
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
		text := form.Path + "?" + form.RawQuery
		if q, err := url.QueryUnescape(form.RawQuery); err == nil {
			text += "?" + q
		}
		if !g.allowDestructive && destructive.MatchString(text) {
			return refusedPath
		}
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
