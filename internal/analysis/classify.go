// Package analysis derives security views — an attack map and a STRIDE threat
// model — from stored findings. Everything here is a deterministic function of
// the findings (no extra scanning): the same database always yields the same
// output. The class/STRIDE/technique mapping is a documented heuristic keyed on
// the finding type and CWE, not a claim of exploit proof.
package analysis

import "strings"

// Stage is a coarse attack-chain phase, ordered from first to last.
type Stage string

const (
	StageRecon         Stage = "recon"
	StageInitialAccess Stage = "initial-access"
	StageExecution     Stage = "execution"
	StageCredential    Stage = "credential-access"
	StagePrivilege     Stage = "privilege-escalation"
	StageCollection    Stage = "collection"
	StageImpact        Stage = "impact"
)

// stageOrder gives each stage its position in the chain.
var stageOrder = map[Stage]int{
	StageRecon: 0, StageInitialAccess: 1, StageExecution: 2,
	StageCredential: 3, StagePrivilege: 4, StageCollection: 5, StageImpact: 6,
}

// STRIDE categories.
const (
	Spoofing    = "Spoofing"
	Tampering   = "Tampering"
	Repudiation = "Repudiation"
	InfoDisc    = "Information disclosure"
	DoS         = "Denial of service"
	ElevPriv    = "Elevation of privilege"
)

// StrideOrder is the display order of STRIDE categories.
var StrideOrder = []string{Spoofing, Tampering, Repudiation, InfoDisc, DoS, ElevPriv}

// Class is a vulnerability family with its threat-model attributes.
type Class struct {
	Name      string
	Stride    []string
	Stage     Stage
	Technique string // MITRE ATT&CK technique ID (closest match)
	Mitigate  string // generic mitigation used when the finding has none
}

// rule matches a finding to a Class by substring on the lower-cased type or an
// exact CWE id. The first matching rule wins, so specific rules come first.
type rule struct {
	types []string
	cwes  []string
	class Class
}

var rules = []rule{
	{[]string{"sql injection", "sqli", "nosql", "ldap inj", "xpath"}, []string{"CWE-89", "CWE-943", "CWE-90", "CWE-643"},
		Class{"Injection (data store)", []string{Tampering, InfoDisc, ElevPriv}, StageInitialAccess, "T1190", "Use parameterized queries / ORM bindings; validate input against an allowlist."}},
	{[]string{"command injection", "cmdi", "code injection", "template injection", "ssti", "deserializ", "jndi", "remote code"}, []string{"CWE-78", "CWE-94", "CWE-95", "CWE-502", "CWE-917", "CWE-1336"},
		Class{"Code / command execution", []string{Tampering, ElevPriv}, StageExecution, "T1059", "Never pass untrusted input to interpreters, shells or template engines; sandbox and drop privileges."}},
	{[]string{"xxe", "xml external"}, []string{"CWE-611"},
		Class{"XML external entity", []string{InfoDisc, DoS}, StageCollection, "T1190", "Disable DTDs and external entity resolution in XML parsers."}},
	{[]string{"ssrf", "server-side request"}, []string{"CWE-918"},
		Class{"Server-side request forgery", []string{InfoDisc, ElevPriv}, StageInitialAccess, "T1190", "Allowlist outbound hosts; block internal and metadata IP ranges."}},
	{[]string{"path traversal", "lfi", "local file", "rfi", "file inclusion", "directory traversal"}, []string{"CWE-22", "CWE-98", "CWE-73"},
		Class{"File access / inclusion", []string{InfoDisc, Tampering}, StageCollection, "T1190", "Resolve paths and verify they stay inside the base directory; never include user-supplied paths."}},
	{[]string{"xss", "cross-site scripting", "html injection", "css injection", "dom clobber", "prototype pollution", "postmessage"}, []string{"CWE-79", "CWE-80", "CWE-1321"},
		Class{"Client-side injection", []string{Tampering, Spoofing, InfoDisc}, StageExecution, "T1059", "Contextually encode output; deploy a strict CSP; avoid innerHTML."}},
	{[]string{"idor", "bola", "broken access", "access control", "403 bypass", "mass assign", "privilege"}, []string{"CWE-639", "CWE-284", "CWE-285", "CWE-862", "CWE-863", "CWE-915"},
		Class{"Broken access control", []string{ElevPriv, InfoDisc}, StagePrivilege, "T1068", "Enforce authorization server-side on every request and check object ownership."}},
	{[]string{"jwt", "oauth", "saml", "session fixation", "session", "csrf", "authentication", "password reset", "mfa", "weak password", "default credential", "login"}, []string{"CWE-287", "CWE-384", "CWE-352", "CWE-521", "CWE-613", "CWE-347"},
		Class{"Authentication / session weakness", []string{Spoofing, Repudiation, ElevPriv}, StageCredential, "T1078", "Use vetted auth libraries, short-lived tokens, HttpOnly/SameSite cookies and CSRF protection."}},
	{[]string{"secret", "api key", "token exposed", "credential", "private key", ".env", "hardcoded"}, []string{"CWE-798", "CWE-312", "CWE-321", "CWE-540"},
		Class{"Exposed secrets", []string{InfoDisc, Spoofing}, StageCredential, "T1552", "Rotate the secret, remove it from the artifact and load secrets from a secret manager."}},
	{[]string{"cache", "smuggling", "desync", "host header", "crlf", "response splitting", "redirect", "cors", "clickjack", "tabnab"}, []string{"CWE-444", "CWE-113", "CWE-601", "CWE-346", "CWE-1021", "CWE-524"},
		Class{"Protocol / cache abuse", []string{Tampering, Spoofing, InfoDisc}, StageInitialAccess, "T1189", "Normalise and validate Host/headers; fix cache keys and CORS allowlists; restrict redirects."}},
	{[]string{"rate limit", "denial", "redos", "dos ", "resource exhaustion", "race condition"}, []string{"CWE-400", "CWE-770", "CWE-1333", "CWE-362"},
		Class{"Availability / abuse", []string{DoS, Tampering}, StageImpact, "T1499", "Apply rate limits, request size limits and timeouts; make critical operations atomic."}},
	{[]string{"upload"}, []string{"CWE-434"},
		Class{"Unrestricted file upload", []string{Tampering, ElevPriv}, StageExecution, "T1190", "Restrict type and size, store outside the web root and never execute uploads."}},
	{[]string{"exposure", "disclosure", "stack trace", "directory listing", "debug", "metrics", "swagger", "openapi", "backup", "sensitive", "version", "admin", "banner", "technology"}, []string{"CWE-200", "CWE-209", "CWE-538", "CWE-548", "CWE-215", "CWE-497"},
		Class{"Information exposure", []string{InfoDisc}, StageRecon, "T1592", "Remove or protect debug/admin/spec endpoints and return generic errors."}},
	{[]string{"header", "hsts", "csp", "cookie", "tls", "ssl", "https", "certificate", "misconfig", "autocomplete"}, []string{"CWE-693", "CWE-1004", "CWE-614", "CWE-319", "CWE-326", "CWE-16"},
		Class{"Security misconfiguration", []string{InfoDisc, Tampering}, StageRecon, "T1592", "Set security headers, enforce TLS and secure cookie attributes."}},
}

// fallbackClass is used when no rule matches.
var fallbackClass = Class{"Other weakness", []string{InfoDisc}, StageRecon, "T1592", "Review the finding details and apply the vendor or OWASP guidance."}

// Classify maps a finding type and CWE list to its Class.
func Classify(findingType string, cwes []string) Class {
	t := strings.ToLower(findingType)
	// The finding's own name is the most specific signal, so it is checked across
	// every rule before CWEs. A "Missing Security Header" finding often lists
	// CWE-79 (a CSP mitigates XSS) but is a misconfiguration, not an injection.
	for _, r := range rules {
		for _, sub := range r.types {
			if strings.Contains(t, sub) {
				return r.class
			}
		}
	}
	for _, r := range rules {
		for _, c := range cwes {
			if containsFold(r.cwes, c) {
				return r.class
			}
		}
	}
	return fallbackClass
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}
