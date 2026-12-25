package zap

import (
	"slices"
	"strings"
)

// activeRules are the active scan rules of the pinned release that vigil runs.
// It is an allow list: a rule that is not listed never runs. Left out are
//
//   - rules that open their own socket or change the Host header, which the
//     proxy does not let through: 20015 Heartbleed, 90034 cloud metadata;
//   - rules that can take a target down: 30001 buffer overflow, 30002 format
//     string, 40044 billion laughs;
//   - rules that store data: 40014, 40016 and 40017 (persistent XSS);
//   - time-based rules, because the shared rate limit delays answers and would
//     be mistaken for the database; vigil's own checks account for that:
//     40019-40022, 40027, 90036, 90037;
//   - 40043 Log4Shell, which needs an out-of-band server;
//   - low-value or noisy rules: 10047, 10058, 10104, 10106.
var activeRules = []string{
	"0",     // Directory browsing
	"6",     // Path traversal
	"7",     // Remote file inclusion
	"10045", // Source code disclosure, /WEB-INF
	"10048", // Shellshock
	"20017", // Source code disclosure, CVE-2012-1823
	"20019", // External redirect
	"40003", // CRLF injection
	"40008", // Parameter tampering
	"40009", // Server-side include
	"40012", // Reflected XSS
	"40018", // SQL injection
	"40028", // ELMAH
	"40029", // Trace.axd
	"40032", // htaccess file
	"40034", // Environment file
	"40035", // Hidden files
	"40042", // Spring Actuator
	"40045", // Spring4Shell
	"90017", // XSLT injection
	"90019", // Server-side code injection
	"90020", // OS command injection
	"90021", // XPath injection
	"90023", // XXE
	"90024", // Padding oracle
	"90035", // Server-side template injection
}

// postRules send POST requests of their own, so they need that method.
var postRules = []string{
	"20018", // Remote code execution, CVE-2012-1823
	"40048", // React2Shell
}

// unsafeRules are those of activeRules that Settings.Safe leaves out.
var unsafeRules = []string{
	"7",     // Remote file inclusion: makes the target load a page of a third party
	"40045", // Spring4Shell: sends POST requests
	"90017", // XSLT injection: makes the target open connections
	"90023", // XXE: needs requests with a body
}

// quietPassiveRules say nothing about the security of a target.
var quietPassiveRules = []string{
	"10096", // Timestamp disclosure
	"10109", // Modern web application
	"10116", // ZAP is out of date
}

// classRules are the rules that test what one of vigil's detector classes tests:
// active rules and passive ones.
var classRules = map[string][]string{
	"sqli":             {"40018"},
	"xss":              {"40012"},
	"cmdi":             {"90020", "90019", "10048", "40045", "20018", "40048"},
	"lfi":              {"6"},
	"rfi":              {"7"},
	"xxe":              {"90023"},
	"ssti":             {"90035"},
	"open-redirect":    {"20019"},
	"crlf":             {"40003"},
	"xpath":            {"90021"},
	"xslt":             {"90017"},
	"ssi":              {"40009"},
	"padding-oracle":   {"90024"},
	"exposure":         {"0", "10045", "20017", "40028", "40029", "40032", "40034", "40035", "40042"},
	"security-headers": {"10015", "10019", "10020", "10021", "10035", "10036", "10037", "10038", "10055", "10061"},
	"session-mgmt":     {"10010", "10011", "10054", "90033"},
	"csrf":             {"10202"},
	"cors":             {"10098"},
	"data-exposure":    {"10024", "10025", "10062"},
	"stack-trace":      {"10023", "90022"},
	"tabnabbing":       {"10108"},
}

// Select applies the operator's choice of detector classes: the rules of the
// skipped ones do not run and, when only is not empty, neither does anything
// but the rules of those classes (passive rules of no class still run, they send
// nothing). ZAP cannot be limited to certain parameters, so with params it does
// not attack. It returns what of the choice ZAP cannot follow as asked.
func (s *Settings) Select(skipped, only, params []string) []string {
	var notes, unmapped []string
	for _, class := range skipped {
		if rules, ok := classRules[class]; ok {
			s.SkipRules = append(s.SkipRules, rules...)
		} else {
			unmapped = append(unmapped, class)
		}
	}
	if len(unmapped) > 0 {
		notes = append(notes, "no OWASP ZAP rule is turned off for "+strings.Join(unmapped, ", ")+"; its rules that match no class still run")
	}
	if len(only) > 0 {
		var wanted []string
		for _, class := range only {
			wanted = append(wanted, classRules[strings.ToLower(strings.TrimSpace(class))]...)
		}
		all := slices.Concat(activeRules, postRules)
		for _, rules := range classRules {
			all = append(all, rules...)
		}
		slices.Sort(all)
		s.SkipRules = append(s.SkipRules, without(slices.Compact(all), wanted)...)
		if !s.Passive && len(s.rules()) == 0 {
			s.Passive = true
			notes = append(notes, "OWASP ZAP has no attack rule for "+strings.Join(only, ", ")+": it only follows links and inspects the answers")
		}
	}
	if len(params) > 0 && !s.Passive {
		s.Passive = true
		notes = append(notes, "OWASP ZAP cannot test only certain parameters: it does not attack, it only follows links and inspects the answers")
	}
	return notes
}

// identity says which vigil finding type an alert corresponds to.
type identity struct {
	kind  string
	param string // vigil's name for the header concerned
	// detail puts ZAP's alert name in the title: one cookie can have several
	// problems, and each exposed file is a finding of its own.
	detail bool
}

const (
	missingHeader = "Missing Security Header"
	leakyHeader   = "Information Disclosure Header"
	badCookie     = "Cookie/Session Misconfiguration"
	exposedFile   = "Sensitive File Exposure"
)

// identities maps ZAP's alert references ("10020-1") or, for all alerts of a
// rule, rule ids to vigil's own finding types, so that a bug both engines find
// is reported once. Other alerts keep ZAP's name.
var identities = map[string]identity{
	"6":     {kind: "Local File Inclusion / Path Traversal"},
	"7":     {kind: "Remote File Inclusion"},
	"20019": {kind: "Open Redirect"},
	"40003": {kind: "CRLF Injection"},
	"40009": {kind: "SSI Injection"},
	"40012": {kind: "Cross-Site Scripting (XSS)"},
	"40018": {kind: "SQL Injection"},
	"90017": {kind: "XSLT Injection"},
	"90020": {kind: "Command Injection"},
	"90021": {kind: "XPath Injection"},
	"90023": {kind: "XML External Entity (XXE) Injection"},
	"90024": {kind: "Padding Oracle"},
	"90035": {kind: "Server-Side Template Injection"},

	"10045": {kind: exposedFile, detail: true},
	"40032": {kind: exposedFile, detail: true},
	"40034": {kind: exposedFile, detail: true},
	"40035": {kind: exposedFile, detail: true},

	"10020-1": {kind: missingHeader, param: "X-Frame-Options"},
	"10021":   {kind: missingHeader, param: "X-Content-Type-Options"},
	"10035-1": {kind: missingHeader, param: "Strict-Transport-Security"},
	"10038-1": {kind: missingHeader, param: "Content-Security-Policy"},
	"10036":   {kind: leakyHeader, param: "Server"},
	"10037":   {kind: leakyHeader, param: "X-Powered-By"},
	"10061":   {kind: leakyHeader, param: "X-AspNet-Version"},

	"10010": {kind: badCookie, detail: true},
	"10011": {kind: badCookie, detail: true},
	"10054": {kind: badCookie, detail: true},
	"90033": {kind: badCookie, detail: true},
}
