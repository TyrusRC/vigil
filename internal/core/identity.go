package core

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
)

// originWideClasses are findings whose Parameter names something the whole site
// shares (a cookie, a response header), not an input of one page. They are one
// finding per origin however many pages show them.
var originWideClasses = map[string]bool{
	"cookie-session-misconfiguration": true,
	"missing-security-header":         true,
	"insecure-security-header":        true,
	"information-disclosure-header":   true,
	"insecure-randomness-token":       true,
}

// AssignIdentity fills Class and Fingerprint. It must run before anything
// rewrites Type or Title for display: both are part of the identity. A class or
// fingerprint that is already set is kept, so a detector whose label is reworded
// can set Class to the old value and keep its findings' identity.
func (f *Finding) AssignIdentity() {
	if f.Class == "" {
		f.Class = classSlug(f.Type)
	}
	if f.Fingerprint == "" {
		sum := sha256.Sum256([]byte("v1\n" + f.identityKey()))
		f.Fingerprint = hex.EncodeToString(sum[:16])
	}
}

// identityKey names the bug itself: what it is and where it lives, without
// anything that changes between runs (payload, evidence, query values, the page
// on which a site-wide issue was noticed first).
//
//   - an injectable parameter: class, origin, path, parameter;
//   - a site-wide issue: class, title, origin (and the cookie or header name).
//
// Findings on different origins never share a key.
func (f *Finding) identityKey() string {
	class := f.Class
	if class == "" {
		class = classSlug(f.Type)
	}
	origin, path := splitURL(f.URL)
	param := strings.ToLower(strings.TrimSpace(f.Parameter))
	title := slug(f.Title)
	if param != "" {
		if originWideClasses[class] {
			path = ""
		}
		if f.Title == f.Type { // only repeats the class, plus the technique that hit
			title = ""
		}
	} else {
		path = ""
	}
	return strings.Join([]string{class, title, origin, path, param}, "\n")
}

// splitURL returns the canonical scheme://host[:port] and path of a URL.
// Unparseable input is returned whole as the origin.
func splitURL(raw string) (origin, path string) {
	canonical := canonicalURL(raw)
	u, err := url.Parse(canonical)
	if err != nil || u.Host == "" {
		return canonical, ""
	}
	path = u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return u.Scheme + "://" + u.Host, path
}

// classSlug turns a finding type into a machine id: lower case, words joined by
// hyphens, without the technique in parentheses. "SQL Injection (Error-Based)"
// becomes "sql-injection".
func classSlug(t string) string {
	if i := strings.Index(t, "("); i > 0 {
		t = t[:i]
	}
	return slug(t)
}

func slug(s string) string {
	var b strings.Builder
	gap := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if gap && b.Len() > 0 {
				b.WriteByte('-')
			}
			gap = false
			b.WriteRune(r)
			continue
		}
		gap = true
	}
	return b.String()
}
