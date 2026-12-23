package core

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Finding represents a discovered security vulnerability.
type Finding struct {
	// Identification
	ID   string `json:"id"` // random per run
	Tool string `json:"tool,omitempty"`
	// Class is the machine id of the finding type and Fingerprint identifies the
	// same bug across runs; see AssignIdentity.
	Class       string `json:"class,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`

	// Classification
	Type       string     `json:"type"`
	Severity   Severity   `json:"severity"`
	Confidence Confidence `json:"confidence"`

	// Details
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	URL         string `json:"url"`
	Parameter   string `json:"parameter,omitempty"`

	// Evidence
	Evidence string `json:"evidence,omitempty"`
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`

	// OWASP Mapping
	WSTG       []string `json:"wstg,omitempty"`
	Top10      []string `json:"top10,omitempty"`
	APITop10   []string `json:"api_top10,omitempty"`
	CWE        []string `json:"cwe,omitempty"`
	CVSS       float64  `json:"cvss,omitempty"`
	CVSSVector string   `json:"cvss_vector,omitempty"`

	// Reproduce is a ready-to-run curl command that replays the request which
	// exposed the issue, so a reader can verify it without the scanner.
	Reproduce string `json:"reproduce,omitempty"`

	// AuthRequired records, for an authenticated scan, whether the finding's URL
	// needs a login (true) or answers anonymous visitors too (false). Nil means
	// it was not checked. CVSS uses it to pick PR:L or PR:N.
	AuthRequired *bool `json:"auth_required,omitempty"`

	// Remediation
	Remediation string   `json:"remediation,omitempty"`
	References  []string `json:"references,omitempty"`

	// Status
	Verified  bool      `json:"verified,omitempty"`
	Timestamp time.Time `json:"timestamp"`

	// Additional metadata
	Metadata map[string]interface{} `json:"metadata,omitempty"`
}

// NewFinding creates a new Finding with the given type and severity.
// Title defaults to vulnType so both the "type" and "title" JSON fields
// carry a human-readable label when the caller does not set Title explicitly.
func NewFinding(vulnType string, severity Severity) *Finding {
	return &Finding{
		ID:         uuid.New().String(),
		Type:       vulnType,
		Title:      vulnType,
		Severity:   severity,
		Confidence: ConfidenceMedium,
		Timestamp:  time.Now(),
		Metadata:   make(map[string]interface{}),
	}
}

// Validate checks if the finding has all required fields.
func (f *Finding) Validate() error {
	if f.ID == "" {
		return errors.New("finding ID is required")
	}
	if f.Type == "" {
		return errors.New("finding type is required")
	}
	if !f.Severity.IsValid() {
		return errors.New("invalid severity")
	}
	if f.Confidence != "" && !f.Confidence.IsValid() {
		return errors.New("invalid confidence")
	}
	if f.URL == "" {
		return errors.New("finding URL is required")
	}
	return nil
}

// DeduplicationKey returns a unique key for deduplication purposes.
func (f *Finding) DeduplicationKey() string {
	data := fmt.Sprintf("%d:%s|%d:%s|%d:%s", len(f.Type), f.Type, len(f.URL), f.URL, len(f.Parameter), f.Parameter)
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:16])
}

// WithOWASPMapping adds OWASP framework mappings to the finding.
func (f *Finding) WithOWASPMapping(wstg, top10, cwe []string) *Finding {
	f.WSTG = wstg
	f.Top10 = top10
	f.CWE = cwe
	return f
}

// At sets the URL and parameter the finding was discovered at and returns the
// finding for fluent chaining.
func (f *Finding) At(url, parameter string) *Finding {
	f.URL = url
	f.Parameter = parameter
	return f
}

// ByTool records the detector or tool that produced the finding and returns
// the finding for fluent chaining.
func (f *Finding) ByTool(tool string) *Finding {
	f.Tool = tool
	return f
}

// SetEvidence sets the evidence details for the finding.
func (f *Finding) SetEvidence(evidence, request, response string) *Finding {
	f.Evidence = evidence
	f.Request = request
	f.Response = response
	return f
}

// WithProof attaches the raw HTTP request and response like Burp's proxy history.
// Shows the full wire format: request line + headers + body, response status + headers + body.
func (f *Finding) WithProof(method, targetURL, payload string, statusCode int, responseBody string) *Finding {
	if method == "" {
		method = "GET"
	}

	// Build raw HTTP request (Burp-style)
	param := f.Parameter
	if param == "" {
		param = "input"
	}
	payloadVal := payload
	if payloadVal == "" {
		payloadVal = f.Evidence
		if idx := strings.Index(payloadVal, "\n"); idx > 0 {
			payloadVal = payloadVal[:idx]
		}
	}
	if strings.HasPrefix(payloadVal, "Payload: ") {
		payloadVal = payloadVal[9:]
	}

	var reqBuilder strings.Builder
	if method == "GET" {
		sep := "?"
		if strings.Contains(targetURL, "?") {
			sep = "&"
		}
		fullURL := fmt.Sprintf("%s%s%s=%s", targetURL, sep, param, payloadVal)
		reqBuilder.WriteString(fmt.Sprintf("%s %s HTTP/1.1\n", method, fullURL))
	} else {
		reqBuilder.WriteString(fmt.Sprintf("%s %s HTTP/1.1\n", method, targetURL))
	}
	// Parse host from URL
	if idx := strings.Index(targetURL, "://"); idx > 0 {
		hostPart := targetURL[idx+3:]
		if slashIdx := strings.Index(hostPart, "/"); slashIdx > 0 {
			hostPart = hostPart[:slashIdx]
		}
		reqBuilder.WriteString(fmt.Sprintf("Host: %s\n", hostPart))
	}
	reqBuilder.WriteString("User-Agent: vigil/1.0\n")
	reqBuilder.WriteString("Accept: */*\n")
	if method == "POST" || method == "PUT" || method == "PATCH" {
		body := fmt.Sprintf("%s=%s", param, payloadVal)
		reqBuilder.WriteString("Content-Type: application/x-www-form-urlencoded\n")
		reqBuilder.WriteString(fmt.Sprintf("Content-Length: %d\n", len(body)))
		reqBuilder.WriteString("\n")
		reqBuilder.WriteString(body)
	}
	f.Request = reqBuilder.String()

	// Build raw HTTP response (Burp-style) — skip if no real response
	if statusCode > 0 && responseBody != "" {
		maxBody := 2000
		body := responseBody
		if len(body) > maxBody {
			body = body[:maxBody] + "\n\n[...truncated...]"
		}
		f.Response = fmt.Sprintf("HTTP/1.1 %d\nContent-Length: %d\n\n%s", statusCode, len(responseBody), body)
	}
	return f
}

// WithExchange attaches the real, captured wire-format HTTP exchange to the
// finding — the actual request (request line + every header + body that went
// on the wire) and response (status line + every header incl. Set-Cookie +
// body) as recorded by the HTTP client. This is the Burp-proxy-history
// evidence: unlike WithProof it invents nothing. Empty arguments are ignored
// so a caller can attach whichever side it captured. Evidence is left intact.
func (f *Finding) WithExchange(request, response string) *Finding {
	if request != "" {
		f.Request = request
	}
	if response != "" {
		f.Response = response
	}
	return f
}

// Age returns the duration since the finding was discovered.
func (f *Finding) Age() time.Duration {
	return time.Since(f.Timestamp)
}

// Findings is a slice of Finding with helper methods.
type Findings []*Finding

// SortBySeverity sorts findings by severity (critical first).
func (f Findings) SortBySeverity() {
	sort.Slice(f, func(i, j int) bool {
		return f[i].Severity.Score() > f[j].Severity.Score()
	})
}

// Deduplicate removes duplicate findings based on deduplication key.
func (f Findings) Deduplicate() Findings {
	best := make(map[string]*Finding)
	order := make([]string, 0, len(f))

	for _, finding := range f {
		key := finding.DeduplicationKey()
		if existing, ok := best[key]; !ok {
			best[key] = finding
			order = append(order, key)
		} else if supersedesForDedup(finding, existing) {
			best[key] = finding
		}
	}

	result := make(Findings, 0, len(order))
	for _, key := range order {
		result = append(result, best[key])
	}
	return result
}

// supersedesForDedup reports whether candidate should replace incumbent when
// both collapse to the same deduplication key. Severity is the primary axis —
// a Critical must never be dropped in favour of a lower-severity duplicate,
// even one with higher confidence (that silently hides the worse bug). Ties
// break on confidence, then on verified status (a confirmed finding carries
// stronger evidence than an unconfirmed one of equal rank).
func supersedesForDedup(candidate, incumbent *Finding) bool {
	if cs, is := candidate.Severity.Score(), incumbent.Severity.Score(); cs != is {
		return cs > is
	}
	if cc, ic := confidenceScore(candidate.Confidence), confidenceScore(incumbent.Confidence); cc != ic {
		return cc > ic
	}
	return candidate.Verified && !incumbent.Verified
}

// confidenceScore returns a numeric score for confidence comparison.
func confidenceScore(c Confidence) int {
	switch c {
	case ConfidenceConfirmed:
		return 4
	case ConfidenceHigh:
		return 3
	case ConfidenceMedium:
		return 2
	case ConfidenceLow:
		return 1
	default:
		return 0
	}
}

// MergeSameRoot collapses findings that are the same bug (see identityKey) into
// one, collecting the affected URLs. A site-wide issue seen on 43 pages (e.g.
// "Web Cache Deception") becomes one entry per origin with the highest
// severity/confidence and an affected_urls list in Metadata. A parameter finding
// is merged only with the same parameter of the same path, and findings on
// different hosts are never merged. Call after Deduplicate.
func (f Findings) MergeSameRoot() Findings {
	type group struct {
		best *Finding
		urls []string
	}
	groups := make(map[string]*group)
	order := make([]string, 0, len(f))

	for _, finding := range f {
		key := finding.identityKey()
		g, ok := groups[key]
		if !ok {
			g = &group{best: finding}
			groups[key] = g
			order = append(order, key)
		} else if betterRepresentative(finding, g.best) {
			g.best = finding
		}
		g.urls = append(g.urls, finding.URL)
		// Keep what an earlier merge (one per crawled page) already collected.
		if earlier, ok := finding.Metadata["affected_urls"].([]string); ok {
			g.urls = append(g.urls, earlier...)
		}
	}

	result := make(Findings, 0, len(order))
	for _, key := range order {
		g := groups[key]
		sort.Strings(g.urls)
		if urls := slices.Compact(g.urls); len(urls) > 1 {
			if g.best.Metadata == nil {
				g.best.Metadata = make(map[string]interface{})
			}
			g.best.Metadata["affected_urls"] = urls
			g.best.Metadata["affected_count"] = len(urls)
		}
		result = append(result, g.best)
	}
	return result
}

// betterRepresentative reports whether candidate should stand for a group of
// merged findings. Ties go to the shortest, then alphabetically first URL, so
// the choice does not depend on which detector finished first.
func betterRepresentative(candidate, incumbent *Finding) bool {
	if c, i := severityScore(candidate.Severity), severityScore(incumbent.Severity); c != i {
		return c > i
	}
	if c, i := confidenceScore(candidate.Confidence), confidenceScore(incumbent.Confidence); c != i {
		return c > i
	}
	if len(candidate.URL) != len(incumbent.URL) {
		return len(candidate.URL) < len(incumbent.URL)
	}
	return candidate.URL < incumbent.URL
}

// severityScore returns a numeric score for severity comparison.
func severityScore(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// FilterBySeverity returns findings with the specified severity.
func (f Findings) FilterBySeverity(severity Severity) Findings {
	result := make(Findings, 0)
	for _, finding := range f {
		if finding.Severity == severity {
			result = append(result, finding)
		}
	}
	return result
}

// FilterByMinSeverity returns findings with severity >= minSeverity.
func (f Findings) FilterByMinSeverity(minSeverity Severity) Findings {
	minScore := minSeverity.Score()
	result := make(Findings, 0)
	for _, finding := range f {
		if finding.Severity.Score() >= minScore {
			result = append(result, finding)
		}
	}
	return result
}

// Count returns the total number of findings.
func (f Findings) Count() int {
	return len(f)
}

// CountBySeverity returns a map of severity to count.
func (f Findings) CountBySeverity() map[Severity]int {
	counts := make(map[Severity]int)
	for _, finding := range f {
		counts[finding.Severity]++
	}
	return counts
}

// canonicalURL normalises a URL so cosmetic variants of the same endpoint
// (host case, default port, fragment, trailing slash, query-param order)
// compare equal. Unparseable input is returned trimmed and lower-cased.
func canonicalURL(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return strings.ToLower(raw)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	}
	u.Host = host
	u.Fragment = ""
	if u.Path != "/" {
		u.Path = strings.TrimRight(u.Path, "/")
	}
	u.RawPath = ""
	u.RawQuery = u.Query().Encode() // Encode sorts by key
	return u.String()
}

// vulnClass reduces a finding type to its vulnerability family so that the
// same bug reported under different labels by different engines collapses:
// "SQL Injection (Error-Based)" and "sql-injection" and "SQL Injection" all
// become "sqlinjection". Only the technique suffix in parentheses and
// punctuation/case are ignored; distinct classes stay distinct.
func vulnClass(t string) string {
	if i := strings.Index(t, "("); i > 0 {
		t = t[:i]
	}
	var b strings.Builder
	for _, r := range strings.ToLower(t) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// consolidationKey identifies "the same bug at the same place" across engines.
func (f *Finding) consolidationKey() string {
	return vulnClass(f.Type) + "|" + canonicalURL(f.URL) + "|" + strings.ToLower(strings.TrimSpace(f.Parameter))
}

// detectorName is the engine label recorded in the detected_by metadata.
func (f *Finding) detectorName() string {
	if f.Tool != "" {
		return f.Tool
	}
	return "native"
}

// Consolidate is the cross-source deduplication pass: it merges findings that
// describe the same bug (same vulnerability class, canonical URL and
// parameter) even when they come from different engines — native detectors,
// the template engine, or external tools such as sqlmap/dalfox/nuclei — and
// then collapses same-root-cause findings across URLs (MergeSameRoot).
//
// The survivor is chosen by supersedesForDedup (severity, confidence,
// verified). Missing evidence (request/response/references/CWE...) is filled
// in from the losers, and every contributing engine is listed in
// Metadata["detected_by"], so corroboration by several tools is preserved
// rather than silently dropped. It does not change DeduplicationKey, which
// the false-positive database depends on.
func (f Findings) Consolidate() Findings {
	best := make(map[string]*Finding)
	engines := make(map[string][]string)
	order := make([]string, 0, len(f))

	for _, finding := range f {
		key := finding.consolidationKey()
		name := finding.detectorName()
		incumbent, ok := best[key]
		if !ok {
			best[key] = finding
			order = append(order, key)
			engines[key] = []string{name}
			continue
		}
		if !containsString(engines[key], name) {
			engines[key] = append(engines[key], name)
		}
		if supersedesForDedup(finding, incumbent) {
			absorbMissing(finding, incumbent)
			best[key] = finding
		} else {
			absorbMissing(incumbent, finding)
		}
	}

	merged := make(Findings, 0, len(order))
	for _, key := range order {
		winner := best[key]
		if len(engines[key]) > 1 {
			if winner.Metadata == nil {
				winner.Metadata = make(map[string]interface{})
			}
			winner.Metadata["detected_by"] = engines[key]
		}
		merged = append(merged, winner)
	}
	return merged.MergeSameRoot()
}

// absorbMissing copies evidence fields the winner lacks from the loser.
func absorbMissing(winner, loser *Finding) {
	if winner.Request == "" {
		winner.Request = loser.Request
	}
	if winner.Response == "" {
		winner.Response = loser.Response
	}
	if winner.Evidence == "" {
		winner.Evidence = loser.Evidence
	}
	if winner.Remediation == "" {
		winner.Remediation = loser.Remediation
	}
	if len(winner.CWE) == 0 {
		winner.CWE = loser.CWE
	}
	if len(winner.References) == 0 {
		winner.References = loser.References
	}
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// ParamContextKey is the Metadata key under which the scanner records how a
// parameter was injected, so verification can replay the same request shape.
const ParamContextKey = "param_context"

// ParamContext is the injection point of a finding: the parameter itself and
// the other fields of its form that must be sent with it for the page to react
// (for example a Submit button).
type ParamContext struct {
	Param    Parameter
	Siblings []Parameter
}

// MarshalJSON keeps the replay context out of reports: its sibling values can
// include live anti-forgery tokens.
func (ParamContext) MarshalJSON() ([]byte, error) { return []byte("null"), nil }
