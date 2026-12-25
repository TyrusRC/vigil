// Package crawl implements a state-aware crawler. Unlike a plain breadth-first
// crawl that dedups by URL, it dedups expansion by a structural *state
// fingerprint* — the shape of the actions a page offers (its links and forms).
// Two different URLs that render the same state are expanded once, and the same
// URL that renders different states (e.g. logged-out vs logged-in) is treated
// as distinct states worth exploring. This reaches endpoints that only become
// reachable after a state transition, in the spirit of state-aware black-box
// scanning (cf. "Enemy of the State").
package crawl

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"

	"golang.org/x/net/html"
)

// FormField captures an individual form input's metadata for smart filling.
type FormField struct {
	Name    string
	Type    string // input type: text, password, email, hidden, etc.
	Value   string // default/pre-filled value
	TagName string // input, select, textarea
}

// Form is a normalized HTML form: its submission target, method, and the names
// of its inputs. These define part of a page's action shape.
type Form struct {
	Action       string
	Method       string
	Fields       []string // field names only (used for fingerprinting)
	FieldDetails []FormField
}

// Fingerprint returns a stable hash of a page's structural state: the sorted
// set of link paths plus the sorted set of form signatures. Visible text, link
// order, and the page title are deliberately ignored so cosmetic differences do
// not fragment the state space.
func Fingerprint(htmlBody string) string {
	links := extractLinks(htmlBody)
	paths := make([]string, 0, len(links))
	for _, l := range links {
		paths = append(paths, normalizePath(l))
	}
	sort.Strings(paths)
	paths = dedupSorted(paths)

	baseHref := extractBaseHref(htmlBody)
	forms := extractForms(htmlBody)
	formSigs := make([]string, 0, len(forms))
	for _, f := range forms {
		action := f.Action
		if action == "" {
			action = "/"
		} else if baseHref != "" && !strings.Contains(action, "://") {
			action = strings.TrimRight(baseHref, "/") + "/" + strings.TrimLeft(action, "/")
		}
		fields := append([]string(nil), f.Fields...)
		sort.Strings(fields)
		formSigs = append(formSigs, f.Method+" "+normalizePath(action)+" ["+strings.Join(fields, ",")+"]")
	}
	sort.Strings(formSigs)

	h := sha256.New()
	h.Write([]byte(strings.Join(paths, "\n")))
	h.Write([]byte("\x00forms\x00"))
	h.Write([]byte(strings.Join(formSigs, "\n")))
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// extractLinks returns the raw href values of link-bearing elements:
// <a>, <area>, and <meta http-equiv="refresh"> content URLs.
func extractLinks(htmlBody string) []string {
	doc, err := html.Parse(strings.NewReader(htmlBody))
	if err != nil {
		return nil
	}
	var links []string
	walk(doc, func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		tag := strings.ToLower(n.Data)
		switch tag {
		case "a", "area":
			if href, ok := attrValue(n, "href"); ok && strings.TrimSpace(href) != "" {
				links = append(links, href)
			}
		case "frame", "iframe":
			if src, ok := attrValue(n, "src"); ok && strings.TrimSpace(src) != "" {
				links = append(links, src)
			}
		case "meta":
			equiv, _ := attrValue(n, "http-equiv")
			if strings.EqualFold(equiv, "refresh") {
				if content, ok := attrValue(n, "content"); ok {
					if u := parseMetaRefreshURL(content); u != "" {
						links = append(links, u)
					}
				}
			}
		}
	})
	return links
}

// extractBaseHref returns the href from the first <base> tag, if any.
func extractBaseHref(htmlBody string) string {
	doc, err := html.Parse(strings.NewReader(htmlBody))
	if err != nil {
		return ""
	}
	var base string
	walk(doc, func(n *html.Node) {
		if base != "" {
			return
		}
		if n.Type == html.ElementNode && strings.EqualFold(n.Data, "base") {
			if href, ok := attrValue(n, "href"); ok {
				base = href
			}
		}
	})
	return base
}

// parseMetaRefreshURL extracts the URL from a meta refresh content value
// like "5;url=https://example.com".
func parseMetaRefreshURL(content string) string {
	lower := strings.ToLower(content)
	idx := strings.Index(lower, "url=")
	if idx < 0 {
		return ""
	}
	u := strings.TrimSpace(content[idx+4:])
	u = strings.Trim(u, "'\"")
	return u
}

// extractForms returns the normalized forms in the document.
func extractForms(htmlBody string) []Form {
	doc, err := html.Parse(strings.NewReader(htmlBody))
	if err != nil {
		return nil
	}
	var forms []Form
	walk(doc, func(n *html.Node) {
		if n.Type != html.ElementNode || !strings.EqualFold(n.Data, "form") {
			return
		}
		f := Form{Method: "GET"}
		if a, ok := attrValue(n, "action"); ok {
			f.Action = a
		}
		if m, ok := attrValue(n, "method"); ok && strings.TrimSpace(m) != "" {
			f.Method = strings.ToUpper(strings.TrimSpace(m))
		}
		walk(n, func(c *html.Node) {
			if c.Type != html.ElementNode {
				return
			}
			tag := strings.ToLower(c.Data)
			if tag != "input" && tag != "select" && tag != "textarea" {
				return
			}
			name, ok := attrValue(c, "name")
			if !ok || name == "" {
				return
			}
			f.Fields = append(f.Fields, name)
			fd := FormField{Name: name, TagName: tag}
			if typ, ok := attrValue(c, "type"); ok {
				fd.Type = strings.ToLower(strings.TrimSpace(typ))
			}
			if val, ok := attrValue(c, "value"); ok {
				fd.Value = val
			}
			f.FieldDetails = append(f.FieldDetails, fd)
		})
		forms = append(forms, f)
	})
	return forms
}

// normalizePath reduces a URL or href to a comparable path: scheme/host/query/
// fragment are dropped and a trailing slash is trimmed (except for root).
func normalizePath(raw string) string {
	s := raw
	if i := strings.Index(s, "://"); i >= 0 {
		rest := s[i+3:]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			s = rest[j:]
		} else {
			s = "/"
		}
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 1 {
		s = strings.TrimRight(s, "/")
	}
	if s == "" {
		s = "/"
	}
	return s
}

// attrValue returns the value of the named attribute and whether it was present.
func attrValue(n *html.Node, name string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val, true
		}
	}
	return "", false
}

// walk invokes fn on n and all descendants.
func walk(n *html.Node, fn func(*html.Node)) {
	fn(n)
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		walk(c, fn)
	}
}

// dedupSorted removes adjacent duplicates from a sorted slice.
func dedupSorted(s []string) []string {
	if len(s) == 0 {
		return s
	}
	out := s[:1]
	for _, v := range s[1:] {
		if v != out[len(out)-1] {
			out = append(out, v)
		}
	}
	return out
}
