package techstack

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/TyrusRC/vigil/internal/core"
)

// CVEEntry represents a known CVE for a technology.
type CVEEntry struct {
	ID          string
	Description string
	Severity    string // critical, high, medium, low
	CVSS        float64
	Affected    []versionRange
}

// versionRange is a range of affected versions: from (inclusive) to fixed
// (exclusive).
type versionRange struct{ from, fixed string }

// CorrelateCVEs maps detected technologies to known CVEs and returns findings.
// A CVE is reported only when the detected version is known and lies inside an
// affected range; a product name alone proves nothing.
func CorrelateCVEs(result *DetectionResult, targetURL string) []*core.Finding {
	if result == nil {
		return nil
	}
	seen := make(map[string]bool)
	var findings []*core.Finding
	for _, tech := range result.Technologies {
		for _, cve := range techCVEDatabase[techAlias(tech.Name)] {
			if seen[cve.ID] || !cve.affects(tech.Version) {
				continue
			}
			seen[cve.ID] = true

			f := core.NewFinding(fmt.Sprintf("Known CVE: %s in %s", cve.ID, tech.Name), mapSeverity(cve.Severity))
			f.URL = targetURL
			f.Description = fmt.Sprintf("%s is in the affected range of %s: %s (CVSS %.1f). "+
				"Based on the advertised version only: a distribution package may carry the fix without changing it, "+
				"and the vulnerable feature may not be in use.", tech.String(), cve.ID, cve.Description, cve.CVSS)
			f.Evidence = "Detected version: " + tech.String()
			f.Tool = "techstack-cve-correlator"
			f.Confidence = core.ConfidenceLow
			f.CVSS = cve.CVSS
			f.References = []string{"https://nvd.nist.gov/vuln/detail/" + cve.ID}
			f.Remediation = fmt.Sprintf("Upgrade %s to a patched version.", tech.Name)
			f.WithOWASPMapping(
				[]string{"WSTG-INFO-02"},
				[]string{"A06:2025"},
				[]string{"CWE-1395"},
			)
			findings = append(findings, f)
		}
	}
	return findings
}

// techAlias maps a detected name to its key in techCVEDatabase.
func techAlias(name string) string {
	key := strings.ToLower(strings.TrimSpace(name))
	switch key {
	case "apache":
		return "apache http server"
	case "spring framework":
		return "spring"
	}
	return key
}

func (c CVEEntry) affects(version string) bool {
	low, high, ok := versionSpan(version)
	if !ok {
		return false
	}
	for _, r := range c.Affected {
		if compareVersions(low, parseVersion(r.from)) >= 0 && compareVersions(high, parseVersion(r.fixed)) <= 0 {
			return true
		}
	}
	return false
}

// versionSpan returns the versions a detected version string can stand for, from
// low (inclusive) to high (exclusive). "2.4.49" is one version, but a site that
// only says "8" or "1.18" can be any 8.x or 1.18.x, so a CVE applies only when
// all of them are affected.
func versionSpan(version string) (low, high []int, ok bool) {
	low = parseVersion(version)
	if len(low) == 0 {
		return nil, nil, false
	}
	high = append([]int(nil), low...)
	if len(low) >= 3 {
		return low, append(high, 1), true // just above low, below any later release
	}
	high[len(high)-1]++
	return low, high, true
}

// parseVersion reads the leading dotted numbers of a version: "v1.18.0-6ubuntu"
// gives [1 18 0]. It returns nil when there are none.
func parseVersion(s string) []int {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "v")
	var out []int
	for _, part := range strings.Split(s, ".") {
		digits := part
		if i := strings.IndexFunc(part, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
			digits = part[:i]
		}
		n, err := strconv.Atoi(digits)
		if err != nil {
			break
		}
		out = append(out, n)
		if digits != part {
			break
		}
	}
	return out
}

// compareVersions compares component by component; missing ones count as 0.
func compareVersions(a, b []int) int {
	for i := range max(len(a), len(b)) {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func mapSeverity(s string) core.Severity {
	switch strings.ToLower(s) {
	case "critical":
		return core.SeverityCritical
	case "high":
		return core.SeverityHigh
	case "medium":
		return core.SeverityMedium
	case "low":
		return core.SeverityLow
	default:
		return core.SeverityMedium
	}
}

// techCVEDatabase maps lowercase technology names to CVEs of that product itself
// (not of its plugins or of the platform under it), with the affected versions
// taken from the CVE records. Leave out an entry whose affected versions cannot
// be compared with what a web response reveals.
var techCVEDatabase = map[string][]CVEEntry{
	"nginx": {
		{ID: "CVE-2021-23017", Description: "1-byte memory overwrite in the DNS resolver (needs the resolver directive)", Severity: "high", CVSS: 7.7,
			Affected: []versionRange{{"0.6.18", "1.20.1"}}},
		{ID: "CVE-2022-41741", Description: "Memory corruption in the mp4 module (needs the mp4 directive)", Severity: "high", CVSS: 7.8,
			Affected: []versionRange{{"1.1.3", "1.22.1"}, {"1.23.0", "1.23.2"}}},
		{ID: "CVE-2024-7347", Description: "Worker process crash via the mp4 module (needs the mp4 directive)", Severity: "medium", CVSS: 4.7,
			Affected: []versionRange{{"1.5.13", "1.26.2"}, {"1.27.0", "1.27.1"}}},
	},
	"apache http server": {
		{ID: "CVE-2021-41773", Description: "Path traversal and file disclosure", Severity: "high", CVSS: 7.5,
			Affected: []versionRange{{"2.4.49", "2.4.50"}}},
		{ID: "CVE-2021-42013", Description: "Path traversal and remote code execution (incomplete fix of CVE-2021-41773)", Severity: "critical", CVSS: 9.8,
			Affected: []versionRange{{"2.4.49", "2.4.51"}}},
		{ID: "CVE-2023-25690", Description: "HTTP request smuggling via mod_proxy with RewriteRule", Severity: "critical", CVSS: 9.8,
			Affected: []versionRange{{"2.4.0", "2.4.56"}}},
		{ID: "CVE-2024-38476", Description: "Information disclosure, SSRF or local script execution via backend response headers", Severity: "critical", CVSS: 9.8,
			Affected: []versionRange{{"2.4.0", "2.4.60"}}},
	},
	"flask": {
		{ID: "CVE-2023-30861", Description: "A caching proxy may serve one client's session cookie to another", Severity: "high", CVSS: 7.5,
			Affected: []versionRange{{"0", "2.2.5"}, {"2.3.0", "2.3.2"}}},
	},
	"django": {
		{ID: "CVE-2023-36053", Description: "ReDoS in EmailValidator and URLValidator", Severity: "high", CVSS: 7.5,
			Affected: []versionRange{{"3.2", "3.2.20"}, {"4.0", "4.1.10"}, {"4.2", "4.2.3"}}},
		{ID: "CVE-2024-24680", Description: "Denial of service in the intcomma template filter", Severity: "high", CVSS: 7.5,
			Affected: []versionRange{{"3.2", "3.2.24"}, {"4.2", "4.2.10"}, {"5.0", "5.0.2"}}},
		{ID: "CVE-2024-39614", Description: "Denial of service in get_supported_language_variant()", Severity: "high", CVSS: 7.5,
			Affected: []versionRange{{"4.2", "4.2.14"}, {"5.0", "5.0.7"}}},
	},
	"werkzeug": {
		{ID: "CVE-2023-25577", Description: "Denial of service: unlimited multipart form parts", Severity: "high", CVSS: 7.5,
			Affected: []versionRange{{"0", "2.2.3"}}},
		{ID: "CVE-2023-23934", Description: "Nameless cookies can shadow cookies of the application", Severity: "low", CVSS: 3.5,
			Affected: []versionRange{{"0", "2.2.3"}}},
		{ID: "CVE-2024-49767", Description: "Resource exhaustion while parsing multipart form data", Severity: "high", CVSS: 7.5,
			Affected: []versionRange{{"2.0.0", "3.0.6"}}},
	},
	"tornado": {
		{ID: "CVE-2023-28370", Description: "Open redirect in StaticFileHandler", Severity: "medium", CVSS: 6.1,
			Affected: []versionRange{{"0", "6.3.2"}}},
	},
	"express": {
		{ID: "CVE-2024-29041", Description: "Open redirect in res.location and res.redirect", Severity: "medium", CVSS: 6.1,
			Affected: []versionRange{{"4.14.0", "4.19.0"}}},
	},
	"next.js": {
		{ID: "CVE-2024-34351", Description: "SSRF via Server Actions", Severity: "high", CVSS: 7.5,
			Affected: []versionRange{{"13.4.0", "14.1.1"}}},
		{ID: "CVE-2025-29927", Description: "Authorization bypass via the x-middleware-subrequest header", Severity: "critical", CVSS: 9.1,
			Affected: []versionRange{{"11.1.4", "12.3.5"}, {"13.0.0", "13.5.9"}, {"14.0.0", "14.2.25"}, {"15.0.0", "15.2.3"}}},
	},
	"vue.js": {
		{ID: "CVE-2024-6783", Description: "XSS via prototype pollution in the template compiler", Severity: "medium", CVSS: 4.8,
			Affected: []versionRange{{"2.0.0", "3.0.0"}}},
	},
	"spring": {
		{ID: "CVE-2022-22965", Description: "Spring4Shell: remote code execution via data binding (WAR on Tomcat, JDK 9+)", Severity: "critical", CVSS: 9.8,
			Affected: []versionRange{{"0", "5.2.20"}, {"5.3.0", "5.3.18"}}},
		{ID: "CVE-2024-22243", Description: "Open redirect or SSRF via UriComponentsBuilder", Severity: "high", CVSS: 8.1,
			Affected: []versionRange{{"5.3.0", "5.3.32"}, {"6.0.0", "6.0.17"}, {"6.1.0", "6.1.4"}}},
	},
	"spring boot": {
		{ID: "CVE-2023-20883", Description: "Denial of service when used with a reverse-proxy cache", Severity: "high", CVSS: 7.5,
			Affected: []versionRange{{"0", "2.5.15"}, {"2.6.0", "2.6.15"}, {"2.7.0", "2.7.12"}, {"3.0.0", "3.0.7"}}},
	},
	"apache struts": {
		{ID: "CVE-2017-5638", Description: "S2-045: OGNL injection via Content-Type, remote code execution", Severity: "critical", CVSS: 9.8,
			Affected: []versionRange{{"2.3", "2.3.32"}, {"2.5", "2.5.10.1"}}},
		{ID: "CVE-2023-50164", Description: "File upload path traversal leading to remote code execution", Severity: "critical", CVSS: 9.8,
			Affected: []versionRange{{"2.0.0", "2.5.33"}, {"6.0.0", "6.3.0.2"}}},
	},
	"apache tomcat": {
		{ID: "CVE-2024-50379", Description: "Remote code execution via JSP race (writable default servlet on a case-insensitive file system)", Severity: "critical", CVSS: 9.8,
			Affected: []versionRange{{"8.5.0", "9.0.98"}, {"10.1.0", "10.1.34"}, {"11.0.0", "11.0.2"}}},
		{ID: "CVE-2024-52316", Description: "Authentication bypass with a custom Jakarta Authentication module", Severity: "critical", CVSS: 9.8,
			Affected: []versionRange{{"8.5.0", "9.0.96"}, {"10.1.0", "10.1.31"}}},
	},
	"ruby on rails": {
		{ID: "CVE-2023-22795", Description: "ReDoS in Action Dispatch via If-None-Match", Severity: "high", CVSS: 7.5,
			Affected: []versionRange{{"0", "6.1.7.1"}, {"7.0.0", "7.0.4.1"}}},
		{ID: "CVE-2024-26143", Description: "XSS in the Action Controller translation helpers", Severity: "medium", CVSS: 6.1,
			Affected: []versionRange{{"7.0.0", "7.0.8.1"}, {"7.1.0", "7.1.3.1"}}},
	},
	"php": {
		{ID: "CVE-2024-4577", Description: "CGI argument injection leading to remote code execution (PHP-CGI on Windows)", Severity: "critical", CVSS: 9.8,
			Affected: []versionRange{{"8.1.0", "8.1.29"}, {"8.2.0", "8.2.20"}, {"8.3.0", "8.3.8"}}},
	},
	"drupal": {
		{ID: "CVE-2018-7600", Description: "Drupalgeddon2: remote code execution via the Form API", Severity: "critical", CVSS: 9.8,
			Affected: []versionRange{{"7.0", "7.58"}, {"8.0", "8.3.9"}, {"8.4.0", "8.4.6"}, {"8.5.0", "8.5.1"}}},
	},
	"joomla": {
		{ID: "CVE-2023-23752", Description: "Unauthenticated access to web service endpoints", Severity: "medium", CVSS: 5.3,
			Affected: []versionRange{{"4.0.0", "4.2.8"}}},
	},
	"jquery": {
		{ID: "CVE-2020-11022", Description: "XSS when untrusted HTML reaches DOM manipulation methods", Severity: "medium", CVSS: 6.1,
			Affected: []versionRange{{"1.12.0", "3.5.0"}}},
		{ID: "CVE-2020-11023", Description: "XSS when HTML with <option> elements reaches DOM manipulation methods", Severity: "medium", CVSS: 6.1,
			Affected: []versionRange{{"1.0.3", "3.5.0"}}},
	},
	"lodash": {
		{ID: "CVE-2021-23337", Description: "Command injection via the template function", Severity: "high", CVSS: 7.2,
			Affected: []versionRange{{"0", "4.17.21"}}},
		{ID: "CVE-2020-28500", Description: "ReDoS via toNumber, trim and trimEnd", Severity: "medium", CVSS: 5.3,
			Affected: []versionRange{{"0", "4.17.21"}}},
	},
	"mongodb": {
		{ID: "CVE-2024-1351", Description: "Peer certificate validation may be skipped under some TLS CA settings", Severity: "high", CVSS: 8.8,
			Affected: []versionRange{{"4.4.0", "4.4.29"}, {"5.0.0", "5.0.25"}, {"6.0.0", "6.0.14"}, {"7.0.0", "7.0.6"}}},
	},
	"postgresql": {
		{ID: "CVE-2024-10979", Description: "Code execution by a database user via PL/Perl environment variables", Severity: "high", CVSS: 8.8,
			Affected: []versionRange{{"0", "12.21"}, {"13.0", "13.17"}, {"14.0", "14.14"}, {"15.0", "15.9"}, {"16.0", "16.5"}, {"17.0", "17.1"}}},
	},
	"redis": {
		{ID: "CVE-2023-28856", Description: "Denial of service via HINCRBYFLOAT (authenticated)", Severity: "medium", CVSS: 6.5,
			Affected: []versionRange{{"0", "6.0.19"}, {"6.2.0", "6.2.12"}, {"7.0.0", "7.0.11"}}},
	},
	"elasticsearch": {
		{ID: "CVE-2023-31419", Description: "Stack overflow via a crafted _search query", Severity: "high", CVSS: 7.5,
			Affected: []versionRange{{"7.0.0", "7.17.13"}, {"8.0.0", "8.9.1"}}},
	},
	"log4j": {
		{ID: "CVE-2021-44228", Description: "Log4Shell: remote code execution via JNDI lookups in log messages", Severity: "critical", CVSS: 10.0,
			Affected: []versionRange{{"2.0", "2.15.0"}}},
		{ID: "CVE-2021-45046", Description: "Incomplete fix of Log4Shell in 2.15.0", Severity: "critical", CVSS: 9.0,
			Affected: []versionRange{{"2.0", "2.16.0"}}},
	},
	"node.js": {
		{ID: "CVE-2024-22019", Description: "Denial of service via unbounded chunk extensions", Severity: "high", CVSS: 7.5,
			Affected: []versionRange{{"4.0.0", "18.19.1"}, {"20.0.0", "20.11.1"}, {"21.0.0", "21.6.2"}}},
		{ID: "CVE-2024-22025", Description: "Denial of service when fetch() reads an untrusted URL", Severity: "medium", CVSS: 6.5,
			Affected: []versionRange{{"18.0.0", "18.19.1"}, {"20.0.0", "20.11.1"}, {"21.0.0", "21.6.2"}}},
	},
	"python": {
		{ID: "CVE-2023-24329", Description: "URL blocklist bypass via leading blank characters in urllib.parse", Severity: "high", CVSS: 7.5,
			Affected: []versionRange{{"0", "3.7.17"}, {"3.8.0", "3.8.17"}, {"3.9.0", "3.9.17"}, {"3.10.0", "3.10.12"}, {"3.11.0", "3.11.4"}}},
	},
}
