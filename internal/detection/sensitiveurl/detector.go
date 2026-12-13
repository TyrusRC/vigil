// Package sensitiveurl flags credentials, tokens and personal data carried in
// URL query strings (CWE-598). URLs end up in server and proxy logs, browser
// history and Referer headers, so secrets belong in the body or a header.
package sensitiveurl

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/http"
)

// minValueLen ignores empty or one-character values (flags like ?token=1 on a
// form's own placeholder) that carry no real secret.
const minValueLen = 4

// maxLinks bounds how many page links one scan examines.
const maxLinks = 200

// credentialParam matches parameter names that carry a secret.
var credentialParam = regexp.MustCompile(`(?i)^(password|passwd|pwd|pass|secret|client_secret|api[_-]?key|apikey|access_token|refresh_token|id_token|token|auth_token|bearer|jwt|session_?id|sessionid|sess_?id|jsessionid|phpsessid|sid|otp|totp|cvv|cvc|card_?number|ssn)$`)

// highImpactParam marks names whose exposure is worse than a session token.
var highImpactParam = regexp.MustCompile(`(?i)^(password|passwd|pwd|pass|secret|client_secret|cvv|cvc|card_?number|ssn)$`)

// jwtValue matches a JSON Web Token regardless of the parameter name.
var jwtValue = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`)

// Detector inspects a page's own URL and the links it contains.
type Detector struct {
	client *http.Client
}

// New creates a Detector.
func New(client *http.Client) *Detector { return &Detector{client: client} }

// Detect examines targetURL and every link, form action and script/image source
// on the page, so a secret passed in a link is found even when the entry URL is
// clean.
func (d *Detector) Detect(ctx context.Context, targetURL string) ([]*core.Finding, error) {
	urls := []string{targetURL}
	resp, err := d.client.Get(ctx, targetURL)
	if err == nil && resp != nil && resp.Body != "" {
		urls = append(urls, linksIn(resp.Body, targetURL)...)
	}
	return AnalyzeURLs(urls), nil
}

// AnalyzeURLs returns one finding per (URL path, parameter) that carries a
// sensitive value, de-duplicated across the input.
func AnalyzeURLs(urls []string) []*core.Finding {
	seen := map[string]bool{}
	var findings []*core.Finding
	for _, raw := range urls {
		for _, f := range analyze(raw) {
			key := f.URL + "\x00" + f.Parameter
			if !seen[key] {
				seen[key] = true
				findings = append(findings, f)
			}
		}
	}
	return findings
}

func analyze(raw string) []*core.Finding {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return nil
	}
	var findings []*core.Finding
	for name, values := range u.Query() {
		for _, v := range values {
			if len(v) < minValueLen {
				continue
			}
			byName := credentialParam.MatchString(name)
			if !byName && !jwtValue.MatchString(v) {
				continue
			}
			findings = append(findings, newFinding(u, name, v, byName))
			break
		}
	}
	return findings
}

func newFinding(u *url.URL, name, value string, byName bool) *core.Finding {
	severity := core.SeverityMedium
	if highImpactParam.MatchString(name) {
		severity = core.SeverityHigh
	}
	// Report the URL without its query so the secret is not copied into the
	// report; the parameter name and a redacted sample identify it.
	clean := *u
	clean.RawQuery = ""
	f := core.NewFinding("Sensitive Data in URL", severity).At(clean.String(), name)
	f.Description = fmt.Sprintf("The query parameter %q carries a credential, token or personal value. "+
		"URLs are stored in server and proxy logs, browser history and Referer headers sent to third parties.", name)
	f.Evidence = fmt.Sprintf("%s=%s (%d characters, redacted)", name, redact(value), len(value))
	f.Tool = "sensitiveurl-detector"
	f.Confidence = core.ConfidenceMedium
	if byName {
		f.Confidence = core.ConfidenceHigh
	}
	f.Remediation = "Send secrets in the request body or an Authorization/Cookie header, never in the URL. " +
		"Rotate any value that has already appeared in a URL."
	f.WithOWASPMapping([]string{"WSTG-INFO-05"}, []string{"A04:2025"}, []string{"CWE-598"})
	return f
}

// redact keeps three leading characters so an analyst can recognise the value
// without the report becoming a second copy of the secret.
func redact(v string) string {
	if len(v) <= 3 {
		return strings.Repeat("*", len(v))
	}
	return v[:3] + "…"
}

// linksIn extracts absolute URLs from href, src and form action attributes.
func linksIn(body, base string) []string {
	baseURL, err := url.Parse(base)
	if err != nil {
		return nil
	}
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return nil
	}
	var out []string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if len(out) >= maxLinks {
			return
		}
		if n.Type == html.ElementNode {
			for _, a := range n.Attr {
				if a.Key != "href" && a.Key != "src" && a.Key != "action" {
					continue
				}
				if ref, perr := baseURL.Parse(a.Val); perr == nil && strings.Contains(ref.RawQuery, "=") {
					out = append(out, ref.String())
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out
}
