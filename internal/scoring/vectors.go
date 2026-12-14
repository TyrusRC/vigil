package scoring

import "github.com/TyrusRC/vigil/internal/core"

// cweVectors maps the high-impact CWEs the detectors emit to a representative
// CVSS v4.0 base vector. Unmapped CWEs fall through to the severity table.
// These are default/representative scores, not context-specific assessments.
var cweVectors = map[string]string{
	"CWE-89":   "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", // SQLi
	"CWE-78":   "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", // OS command injection
	"CWE-94":   "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", // code injection / SSTI
	"CWE-502":  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", // deserialization
	"CWE-918":  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:L/SI:N/SA:N", // SSRF
	"CWE-611":  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", // XXE
	"CWE-22":   "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", // path traversal / LFI
	"CWE-98":   "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", // RFI
	"CWE-79":   "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", // XSS
	"CWE-352":  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N", // CSRF
	"CWE-601":  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", // open redirect
	"CWE-639":  "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", // IDOR / BOLA
	"CWE-862":  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", // missing authorization
	"CWE-287":  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", // improper authentication
	"CWE-90":   "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", // LDAP injection
	"CWE-91":   "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", // XML injection
	"CWE-943":  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", // NoSQL injection
	"CWE-93":   "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", // CRLF
	"CWE-444":  "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N", // request smuggling
	"CWE-200":  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", // info exposure
	"CWE-319":  "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", // cleartext transmission
	"CWE-400":  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", // resource exhaustion / DoS
	"CWE-1321": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N", // prototype pollution
}

// severityVectors maps a declared severity to a representative vector used when
// no CWE mapping is available. Info maps to an empty vector (score 0).
var severityVectors = map[core.Severity]string{
	core.SeverityCritical: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
	core.SeverityHigh:     "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
	core.SeverityMedium:   "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
	core.SeverityLow:      "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
	core.SeverityInfo:     "",
}

// DefaultVector returns a representative CVSS v4.0 vector for a finding, keyed
// first by any mapped CWE, then by the declared severity. Returns "" when no
// score should be assigned (e.g. Info with no CWE mapping).
func DefaultVector(cwes []string, sev core.Severity) string {
	v, _ := defaultVector(cwes, sev)
	return v
}

// defaultVector also reports whether the vector came from the CWE table.
func defaultVector(cwes []string, sev core.Severity) (string, bool) {
	for _, cwe := range cwes {
		if v, ok := cweVectors[cwe]; ok {
			return v, true
		}
	}
	return severityVectors[sev], false
}
