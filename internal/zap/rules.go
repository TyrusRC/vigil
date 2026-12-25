package zap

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
