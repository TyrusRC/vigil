// Package redact removes credentials from scan results before they are written
// anywhere. Reports travel (tickets, CI artifacts, dashboards), so they must not
// carry a session or token that still works.
package redact

import (
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/http"
)

// Mask replaces a removed value.
const Mask = "[redacted]"

const (
	minConfigured = 8  // shorter configured values would hit ordinary text
	minObserved   = 16 // values only seen in cookies need to look like a secret
)

// Redactor removes a fixed set of known secrets, plus whatever sits in
// credential headers (Cookie, Authorization, X-Api-Key, ...).
type Redactor struct {
	secrets  []string
	userinfo []string // "user:password@" of known URLs
}

// URLs makes the Redactor drop the login part of these URLs wherever it appears.
func (r *Redactor) URLs(urls ...string) *Redactor {
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || u.User == nil {
			continue
		}
		_, rest, _ := strings.Cut(raw, "://")
		authority := rest
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			authority = rest[:i]
		}
		written := authority[:strings.LastIndex(authority, "@")+1]
		for _, form := range []string{written, u.User.String() + "@"} {
			r.userinfo = append(r.userinfo, form, url.QueryEscape(form), url.PathEscape(form))
		}
		// A password or a token used as the name can also appear alone.
		name, password := u.User.Username(), ""
		if p, ok := u.User.Password(); ok {
			password = p
		} else {
			password = name
		}
		r.secrets = append(r.secrets, variants([]string{password}, minConfigured)...)
	}
	return r
}

// New returns a Redactor for the given secret values. Empty and very short
// values are ignored. A Cookie header is given as a whole and split here.
func New(cookies []string, values ...string) *Redactor {
	var all []string
	for _, header := range cookies {
		for _, c := range strings.Split(header, ";") {
			if _, v, ok := strings.Cut(c, "="); ok {
				all = append(all, v)
			}
		}
	}
	for _, v := range values {
		all = append(all, v)
		// "Bearer <token>": the token alone is the secret.
		if _, token, ok := strings.Cut(strings.TrimSpace(v), " "); ok {
			all = append(all, token)
		}
	}
	return &Redactor{secrets: variants(all, minConfigured)}
}

// variants drops short values, adds the URL-encoded forms and sorts longest
// first, so a secret that contains another is replaced whole.
func variants(values []string, minLen int) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, v := range values {
		if v = strings.Trim(strings.TrimSpace(v), `"`); len(v) < minLen || v == Mask {
			continue
		}
		add(v)
		add(url.QueryEscape(v))
		add(url.PathEscape(v))
		if dec, err := url.QueryUnescape(v); err == nil && len(dec) >= minLen {
			add(dec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// Findings redacts every text field of every finding in place.
func (r *Redactor) Findings(findings core.Findings) {
	for _, f := range findings {
		if f != nil {
			r.finding(f)
		}
	}
}

func (r *Redactor) finding(f *core.Finding) {
	fields := []*string{&f.Request, &f.Response, &f.Reproduce, &f.Evidence, &f.Description, &f.Title, &f.URL, &f.Remediation}
	// A session cookie of the site shows up in the exchange first and is then
	// quoted elsewhere, so learn the values before replacing anything.
	var observed []string
	for _, s := range fields {
		observed = append(observed, cookieValues(*s, f.Parameter)...)
	}
	secrets := append(append([]string(nil), r.secrets...), variants(observed, minObserved)...)
	clean := func(s string) string { return replaceAll(maskHeaders(r.dropLogins(s), f.Parameter), secrets) }

	for _, s := range fields {
		*s = clean(*s)
	}
	for k, v := range f.Metadata {
		f.Metadata[k] = metadata(v, clean)
	}
}

// Text redacts the known secrets and credential headers in one string.
func (r *Redactor) Text(s string) string {
	return replaceAll(maskHeaders(r.dropLogins(s), ""), r.secrets)
}

func (r *Redactor) dropLogins(s string) string {
	for _, login := range r.userinfo {
		s = strings.ReplaceAll(s, login, "")
	}
	return s
}

func replaceAll(s string, secrets []string) string {
	for _, v := range secrets {
		s = strings.ReplaceAll(s, v, Mask)
	}
	return jwt.ReplaceAllString(s, "$1."+Mask)
}

// jwt matches a signed token; without its signature it no longer authenticates,
// while header and claims stay readable as evidence.
var jwt = regexp.MustCompile(`\b(eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,})\.[A-Za-z0-9_-]{16,}`)

// headers match a header line, and a header argument of a curl command (where a
// quote inside the value is written as '\”).
var headers = []*regexp.Regexp{
	regexp.MustCompile(`(?m)^([ \t]*)([A-Za-z][A-Za-z0-9_-]*):[ \t]*([^\r\n]+)`),
	regexp.MustCompile(`(-H ')([A-Za-z][A-Za-z0-9_-]*):[ \t]*((?:[^']|'\\'')+)`),
}

// maskHeaders masks the values of credential headers. Cookies keep their names
// and attributes, because those are what a finding is usually about. The value
// of the tested parameter stays: it is the payload, not a secret.
func maskHeaders(s, param string) string {
	for _, re := range headers {
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			p := re.FindStringSubmatch(m)
			if strings.EqualFold(p[2], param) || !http.IsCredentialHeader(p[2]) {
				return m
			}
			return p[1] + p[2] + ": " + maskValue(p[2], p[3], param)
		})
	}
	return s
}

func maskValue(name, value, param string) string {
	masked := func(string) string { return Mask }
	switch name = strings.ToLower(name); {
	case name == "cookie":
		return eachCookie(value, param, masked)
	case name == "set-cookie":
		cookie, attrs, found := strings.Cut(value, ";")
		cookie = eachCookie(cookie, "", masked) // issued by the server, never a payload
		if found {
			cookie += ";" + attrs
		}
		return cookie
	case strings.HasSuffix(name, "authorization"):
		if scheme, _, ok := strings.Cut(value, " "); ok {
			return scheme + " " + Mask
		}
	}
	return Mask
}

// eachCookie rewrites the value of every cookie except the tested parameter.
func eachCookie(value, param string, fn func(string) string) string {
	parts := strings.Split(value, ";")
	for i, c := range parts {
		name, v, ok := strings.Cut(c, "=")
		if ok && v != "" && !strings.EqualFold(strings.TrimSpace(name), param) {
			parts[i] = name + "=" + fn(v)
		}
	}
	return strings.Join(parts, ";")
}

// cookieValues returns the cookie values in the header lines of s.
func cookieValues(s, param string) []string {
	var out []string
	for _, re := range headers {
		for _, p := range re.FindAllStringSubmatch(s, -1) {
			value := p[3]
			switch strings.ToLower(p[2]) {
			case "set-cookie":
				value, _, _ = strings.Cut(value, ";")
				eachCookie(value, "", func(v string) string { out = append(out, v); return v })
				continue
			case "cookie":
			default:
				continue
			}
			eachCookie(value, param, func(v string) string { out = append(out, v); return v })
		}
	}
	return out
}

func metadata(v any, clean func(string) string) any {
	switch v := v.(type) {
	case string:
		return clean(v)
	case []string:
		out := make([]string, len(v))
		for i, s := range v {
			out[i] = clean(s)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(v))
		for k, s := range v {
			out[k] = clean(s)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, s := range v {
			out[k] = metadata(s, clean)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, s := range v {
			out[i] = metadata(s, clean)
		}
		return out
	case core.ParamContext:
		v.Param = parameter(v.Param, clean)
		siblings := make([]core.Parameter, len(v.Siblings))
		for i, p := range v.Siblings {
			siblings[i] = parameter(p, clean)
		}
		v.Siblings = siblings
		return v
	}
	return v
}

// parameter masks the original value of a discovered cookie or credential field.
func parameter(p core.Parameter, clean func(string) string) core.Parameter {
	p.Value = clean(p.Value)
	if p.Value != "" && (p.Location == core.ParamLocationCookie || http.IsCredentialHeader(p.Name)) {
		p.Value = Mask
	}
	return p
}
