package analysis

import (
	"net/url"
	"strings"

	"github.com/TyrusRC/vigil/internal/core"
)

// Present makes findings readable for the final report: detector ids such as
// "clickjacking_exposure" become titles, and each finding gets a curl command
// that replays it. It runs once after consolidation, so detectors keep their
// internal ids while they work.
func Present(findings core.Findings) {
	for _, f := range findings {
		if f == nil {
			continue
		}
		if isDetectorID(f.Type) {
			f.Type = headline(f)
			f.Title = f.Type
		}
		if f.Reproduce == "" {
			f.Reproduce = CurlCommand(f)
		}
	}
}

// isDetectorID reports whether a finding name is an internal id (one word with
// underscores or hyphens, no spaces) rather than a written title.
func isDetectorID(name string) bool {
	return name != "" && !strings.ContainsAny(name, " ()") && strings.ContainsAny(name, "-_")
}

// skippedHeaders are set by curl itself or describe the original connection.
var skippedHeaders = map[string]bool{
	"host": true, "content-length": true, "connection": true,
	"accept-encoding": true, "transfer-encoding": true,
}

// CurlCommand returns a curl command that replays the finding's request, or a
// plain GET of its URL when no raw request was captured. It returns "" for a
// finding without a usable http(s) URL. Every value is single-quoted, so the
// command is safe to paste into a shell.
func CurlCommand(f *core.Finding) string {
	base, err := url.Parse(f.URL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return ""
	}
	method, target, headers, body, ok := parseRawRequest(f.Request)
	if !ok {
		return "curl -sk -i " + shellQuote(f.URL)
	}
	full := base.Scheme + "://" + base.Host + target
	if !strings.HasPrefix(target, "/") {
		full = f.URL
	}

	var b strings.Builder
	b.WriteString("curl -sk -i")
	if method != "GET" {
		b.WriteString(" -X " + shellQuote(method))
	}
	for _, h := range headers {
		b.WriteString(" -H " + shellQuote(h))
	}
	if body != "" {
		b.WriteString(" --data-raw " + shellQuote(body))
	}
	b.WriteString(" " + shellQuote(full))
	return b.String()
}

// parseRawRequest splits a captured HTTP/1.x request into its parts.
func parseRawRequest(raw string) (method, target string, headers []string, body string, ok bool) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	head, body, _ := strings.Cut(raw, "\n\n")
	lines := strings.Split(strings.TrimSpace(head), "\n")
	parts := strings.Fields(lines[0])
	if len(parts) < 2 || !isHTTPMethod(parts[0]) {
		return "", "", nil, "", false
	}
	for _, line := range lines[1:] {
		name, _, found := strings.Cut(line, ":")
		if !found || skippedHeaders[strings.ToLower(strings.TrimSpace(name))] {
			continue
		}
		headers = append(headers, strings.TrimSpace(line))
	}
	return parts[0], parts[1], headers, body, true
}

func isHTTPMethod(m string) bool {
	switch m {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// shellQuote wraps s in single quotes, escaping embedded single quotes.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
