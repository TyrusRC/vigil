package scanner

import (
	"time"

	"github.com/TyrusRC/vigil/internal/discovery"
	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/detection/subtakeover"
	"github.com/TyrusRC/vigil/internal/scope"
	"github.com/TyrusRC/vigil/internal/session"
)

// InternalScanConfig configures the internal scanner behavior.
type InternalScanConfig struct {
	// Enable/disable specific checks
	EnableSQLi         bool
	EnableXSS          bool
	EnableCMDI         bool
	EnableSSRF         bool
	EnableLFI          bool
	EnableXXE          bool
	EnableTechScan     bool
	EnableOOB          bool
	EnableNoSQL        bool
	EnableSSTI         bool
	EnableIDOR         bool
	EnableBAC          bool // Function-level broken-access-control differential (needs AuthA)
	EnableJWT          bool
	EnableRedirect     bool
	EnableCORS         bool
	EnableCRLF         bool
	EnableLDAP         bool
	EnableXPath        bool
	EnableHeaderInj    bool
	EnableCSTI         bool
	EnableRFI          bool
	EnableJNDI         bool
	EnableSecHeaders   bool
	EnableExposure     bool
	EnableCloud        bool
	EnableSubTakeover  bool
	EnableTLS          bool
	EnableAuth         bool
	EnableGraphQL      bool
	EnableSmuggling    bool
	EnableBehavior     bool
	EnableLogInj       bool
	EnableFileUpload   bool
	EnableVerbTamper   bool
	EnablePathNorm     bool
	EnableRaceCond     bool
	EnableCSVInj       bool
	EnableWS           bool
	EnableHostHdr      bool
	EnableOAuth        bool
	EnableJSDep        bool   // Detect vulnerable JS libraries via NVD lookup
	NVDAPIKey          string // Optional NVD API key (raises rate limit ~5→50/30s)
	EnableDataExposure bool   // Walk JSON responses for sensitive field names (API3:2023)
	EnableAdminPath    bool   // Probe admin/debug/internal paths (API5:2023, A05:2025)
	EnableAPIVersion   bool   // Probe sibling API versions (API9:2023)
	EnableRateLimit    bool   // Burst-probe for missing server-side rate limits (API4:2023)
	APISpecURL         string // Optional OpenAPI / Swagger JSON URL; empty disables spec-driven runner
	EnableContentType  bool   // Probe JSON endpoints for content-type confusion
	EnableSSE          bool   // Probe text/event-stream endpoints for missing auth
	EnableGRPCReflect  bool   // Probe gRPC reflection service exposure
	EnableH2Reset      bool   // Probe HTTP/2 rapid-reset (CVE-2023-44487); off by default
	EnableH2Continue   bool   // Probe HTTP/2 CONTINUATION flood (CVE-2024 class); off by default
	EnableH2MadeReset  bool   // Probe HTTP/2 MadeYouReset (2025); off by default
	EnableCSRF         bool   // Cross-Site Request Forgery probe
	EnableTabnabbing   bool   // Static HTML scan for target=_blank without rel=noopener
	EnableCSPT         bool   // Client-side path traversal: JS source→sink scan of inline/linked scripts
	EnableReDoS        bool   // Pathological-input timing probe for ReDoS surfaces
	EnablePromptInj    bool   // LLM prompt-injection probe
	EnableXSLT         bool   // XSLT injection probe
	EnableSAMLInj      bool   // SAML SP malformed-envelope probe
	EnableORMLeak      bool   // ORM expansion / over-fetch probe
	EnableTypeJuggling bool   // PHP loose-equality auth bypass probe (login-shaped paths)
	EnableDepConfusion bool   // Internal-package manifest leak probe
	EnableTokenEntropy bool   // Statistical entropy on Set-Cookie / CSRF tokens

	// Wave-G — multi-step / stateful flows + advanced auth, all default-off
	// because they need explicit URLs (login, refresh, logout, OAuth authorize,
	// password-reset confirm, SSRF param, OpenAPI spec). Wiring them on without
	// the URLs they need would only emit noise.
	EnableTimingEnum       bool // Statistical timing-based account enumeration on LoginURL
	EnablePasswordReset    bool // Reset-link host-header poisoning, cross-user token, replay
	EnableSessionLifecycle bool // Refresh rotation, logout invalidation, concurrent sessions
	EnableOAuthFlow        bool // OAuth state binding, redirect_uri match, PKCE downgrade, alg=none
	EnableDNSRebinding     bool // Short-TTL multi-IP + SSRF allowlist bypass via hostname resolution
	EnableHTTP2Advanced    bool // HPACK pollution, SETTINGS flood, flow-control exhaustion
	EnableOpenAPISemantic  bool // Type coercion, discriminator confusion, nullable-default leaks

	// URLs required by Wave-G detectors. Empty disables the corresponding probe.
	RefreshURL       string
	LogoutURL        string
	ProtectedURL     string // Authenticated resource for session-lifecycle probes
	PasswordResetURL string
	OAuthAuthzURL    string
	OAuthTokenURL    string
	OAuthClientID    string
	OAuthRedirectURI string
	SSRFParam        string // Parameter name carrying the SSRF target URL
	DNSRebindingHost string // Optional attacker-controlled rebinding host

	// Wave-H — gap closures from OWASP API/Top10/WSTG mapping audit.
	EnableSessionFixation bool   // WSTG-SESS-03 pre-auth cookie + query-string session
	EnableStackTrace      bool   // WSTG-ERRH-02 framework stack trace disclosure
	EnableMFABypass       bool   // WSTG-ATHN-11 MFA step-skip, null-OTP, brute force, status tamper
	EnablePaddingOracle   bool   // WSTG-CRYP-02 CBC padding oracle on encrypted tokens
	MFASubmitURL          string // OTP submission endpoint
	PaddingOracleToken    string // sample encrypted token to probe (e.g. extracted cookie value)
	PaddingOracleParam    string // param name carrying the token (e.g. "auth")

	EnableCacheDeception  bool   // Web cache deception (extension/path strip + unauth replay)
	EnableCachePoisoning  bool   // Unkeyed-header reflection cache poisoning
	EnableCSSInj          bool   // CSS injection probe (param-level)
	EnableDeser           bool   // Insecure deserialization probe (param-level, Java/PHP/Python/.NET)
	EnableDOMClobber      bool   // DOM clobbering via named-element injection (param-level)
	EnableEmailInj        bool   // Email header injection (CRLF in mail headers, param-level)
	EnableHPP             bool   // HTTP Parameter Pollution (param-level)
	EnableHTMLInj         bool   // HTML injection (non-XSS tag injection, param-level)
	EnableMassAssign      bool   // Mass-assignment with re-fetch verification (param-level)
	EnableProtoPollServer bool   // Server-side prototype pollution (param-level)
	EnableSecondOrder     bool   // Second-order injection (inject-then-verify)
	EnableStoredXSS       bool   // Stored XSS via inject→crawl→match→confirm cycle (slow, opt-in at level >= 3)
	EnableSSI             bool   // Server-Side Includes injection (param-level)
	EnableStorage         bool   // Cookie / session management (Secure, HttpOnly, SameSite, entropy)
	EnablePostMsg         bool   // postMessage origin-validation probe (requires Chrome)
	EnableXSLeaks         bool   // Cross-site leak primitive audit (COOP/COEP/CORP + framing + SameSite correlation)
	EnableJWTAdvanced     bool   // Active JWT forgery replay against authenticated endpoints (requires JWTAdvancedToken)
	JWTAdvancedToken      string // Known-valid JWT to forge from. Empty disables the active probe.
	JWTAdvancedParam      string // Optional query-param name to carry the JWT. When empty, Authorization: Bearer is used.
	EnableGraphQLAdvanced bool   // Field-suggestion recovery, APQ bypass, mutation-over-GET CSRF (probes GraphQL-shaped endpoints only)
	EnableHTTP2Desync     bool   // CL.0 desync timing probe + h2c upgrade acceptance (raw TCP; off by default — sends desync payloads)
	EnableCacheKey        bool   // Cache-key parser divergence (semicolon cloaking, dup-param HPP, encoded-slash) — paired-request differential, safe to leave on
	EnableAuthBypass403   bool   // 401/403 access-control bypass via reverse-proxy trust headers and path-encoding tricks — only fires when baseline is 401/403
	EnableHTTP2Race       bool   // Concurrent-burst race-condition probe on state-change endpoints (off by default — sends real state-changing requests)
	HTTP2RaceURL          string // Target URL for the race-condition burst. Empty disables the probe.
	HTTP2RaceMethod       string // Method for the burst requests. Default POST.
	HTTP2RaceBody         string // Body for each burst request.
	HTTP2RaceContentType  string // Content-Type for the burst body.
	EnableGraphQLDoS      bool   // GraphQL resource-exhaustion probes (alias amplification, depth bomb, batched query) — self-gates on GraphQL response shape
	EnableJKUAbuse        bool   // JWT jku/x5u URL trust probe — requires JWTAdvancedToken + OOB client
	EnableSameSiteLax     bool   // Inspects auth-cookie SameSite attributes; flags missing/Lax/None on auth cookies as CSRF surface
	SameSiteLaxProbeGET   bool   // When true, also probes well-known GET-logout paths to escalate the finding to confirmed CSRF
	EnableWAFDetect       bool   // Passive WAF fingerprinting from response headers/cookies/body; emits SeverityInfo per matched vendor
	EnableXFS             bool   // Clickjacking / Cross-Frame Scripting exposure analyzer (XFO + CSP frame-ancestors + JS framebuster)
	EnableIISTilde        bool   // IIS short-name (~1) enumeration probe; opt-in because it fires 5 anomalous-method requests
	EnableSameSiteScript  bool   // DNS-only probe for localhost.victim.com → 127.0.0.1 misconfigurations (cookie/eTLD+1 leakage)
	EnableLongPwdDoS      bool   // Long-password DoS timing probe on LoginURL; off by default (sends 100k-char POST to a real auth endpoint)
	EnableVHostEnum       bool   // Virtual-host enumeration via Host: header rotation; off by default (issues up to MaxVHosts requests)
	VHostMaxRequests      int    // Cap on vhost wordlist size (default 150 when EnableVHostEnum is on)
	EnableESI             bool   // Edge Side Includes injection probe; injects 6 ESI payloads per URL param
	EnableSolrInject      bool   // Apache Solr parameter-injection probe; injects 6 Solr payloads per URL param
	EnablePHPInject       bool   // PHP user-controlled-sink probe (extract/assert/preg_replace/include/unserialize)
	EnableJavaReflect     bool   // Java reflection abuse probe (Runtime.exec, ProcessBuilder, classLoader chains, JNDI)
	EnableNodeJSInject    bool   // Server-Side JavaScript Injection probe (eval/Function/vm-escape + time-blind sleep)
	EnableArgInject       bool   // Argument-injection probe against wrapped binaries (curl/git/ssh/tar/find/convert/…)
	EnableFileOps         bool   // Arbitrary file create/delete/tamper probe via path traversal
	EnableRSCInject       bool   // React Server Components / Next.js Server-Action injection probe
	EnableWebAuthn        bool   // WebAuthn / passkey endpoint discovery + policy-footgun analysis
	EnableHTTP3Desync     bool   // HTTP/3 advertisement discovery + upstream-CVE fingerprint
	EnableCSPAudit        bool   // Deep CSP policy audit (nonce reuse, strict-dynamic baseline, unsafe-eval+nonce)
	EnableCookieToss      bool   // Cookie-tossing audit: __Host-/Secure prefix, over-broad Domain, missing scoping
	EnableWebhookSig      bool   // Webhook receiver signature-verification audit (missing/wrong/stale)

	// Template scanning
	EnableTemplates bool     // Enable template-based scanning (default false)
	TemplatePaths   []string // Paths to template files or directories
	TemplateTags    []string // Tags to filter templates by

	// Discovery and headless browser settings
	EnableDiscovery     bool   // Auto-discover injectable points (default true)
	EnableStorageInj    bool   // Test storage injection (default false, needs Chrome)
	EnableDOMXSS        bool   // Test DOM-based XSS via headless browser (needs Chrome)
	EnableDeepDOMXSS    bool   // Deep DOM XSS: fragment/postMessage/storage injection with headless confirmation (needs Chrome)
	EnableProtoPoll     bool   // Test client-side prototype pollution via headless browser (needs Chrome)
	EnableDOMRedirect   bool   // Test DOM-based open redirection via headless browser (needs Chrome)
	HeadlessMaxBrowsers int    // Max browser contexts (default 3)
	ChromePath          string // Explicit Chrome binary path

	// SPA crawling (needs Chrome). When EnableSPACrawl is set the scanner
	// drives a headless browser to discover same-origin routes from each
	// seed target and scans them too.
	EnableSPACrawl   bool // Crawl SPA routes via headless browser (default false)
	EnableStateCrawl bool // State-aware HTTP crawl (no browser); dedups by page-state fingerprint

	// Opt-in URL sources that add scan targets.
	EnableContentDiscovery bool     // Request likely paths and keep those that exist
	ContentWords           []string // Replaces the built-in path list when set
	EnableArchiveURLs      bool     // Ask archive services (third parties) for known URLs
	Archive                discovery.ArchiveOptions
	CrawlMaxDepth    int  // BFS depth from each seed (0 = seed page only)
	CrawlMaxPages    int  // Cap on navigated pages (0 = built-in safety limit)
	SubmitForms      bool // Submit discovered forms with test data during crawl (opt-in)

	// Login Sequence Recorder (LSR) — JSON file describing a multi-step
	// login flow: actions (navigate/type/click/submit), session-alive
	// detection rule, and restricted URLs the crawler must never replay.
	LSRPath string // path to LSR JSON file (empty = use --login-* flags instead)

	// Additional configuration for specific detectors
	Subdomains []subtakeover.SubdomainInfo // Subdomain list for takeover detection
	LoginURL   string                      // Login URL for auth testing

	// Two-identity (BOLA) IDOR probe. When AuthA and AuthB are both
	// non-empty the scanner runs idor.DetectCrossIdentity against
	// IDORTargetURL (or the current scan target if empty), reporting
	// when user-A's resource leaks to user-B.
	AuthA         AuthState // identity A (the "victim")
	AuthB         AuthState // identity B (the "attacker")
	IDORTargetURL string    // optional override for the cross-identity probe URL

	// SPA catch-all detection: before running injection detectors on a
	// parameter, send two probes with unrelated values. If both responses
	// have identical body hashes, the server ignores the parameter (static
	// CDN / SPA catch-all routing) and all detectors would false-positive.
	// Enabled by default; set true to skip the pre-check.
	DisableSPACheck bool

	// Scan intensity
	MaxPayloadsPerParam int
	IncludeWAFBypass    bool
	ParamConcurrency    int  // max params tested in parallel (default 10)
	DetectorConcurrency int  // max detector classes per param in parallel (default 3)
	MaxParams           int  // hard cap on total params to test (default 500)
	EnableTimeBasedSQLi bool // enable time-based blind SQLi (slow, 3s+ per probe)

	// Focused test mode: when set, only the named detectors and/or params run.
	// Empty = run everything applicable (default).
	OnlyTests  []string // e.g. ["sqli","cmdi"] — run only these detector classes
	OnlyParams []string // e.g. ["username","X-Auth-Token"] — test only these param names

	// Timeouts
	RequestTimeout time.Duration
	OOBPollTimeout time.Duration

	// ProxyURL and Insecure apply to the headless browser, which is launched
	// before the scan's Config is known. Scanner fills them in from its Config.
	ProxyURL string
	Insecure bool

	// Safe keeps traffic from third parties: the browser loads nothing outside
	// the scope and is never downloaded, and templates send no WHOIS queries.
	Safe bool

	// ExcludeTemplateTags leaves out templates with any of these tags.
	ExcludeTemplateTags []string

	// Verbosity
	Verbose bool

	// Scope gates every outbound request at the HTTP client. When nil the
	// scanner requests any URL it is handed (the previous behavior). The CLI
	// builds it from --scope-host / --include-path / --exclude-path, defaulting
	// the host allowlist to the target host.
	Scope *scope.Scope
	// AllowDestructive lets discovery guess parameter names that may change
	// state, such as logout or reset.
	AllowDestructive bool

	// RateLimitPerSec caps outbound requests per second across the whole scan.
	// Zero (the default) means unlimited. The CLI sets it from --rate.
	RateLimitPerSec float64

	// MaxConsecutiveErrors aborts the scan when this many consecutive
	// connection-level failures occur (target down). Zero uses default (20).
	MaxConsecutiveErrors int

	// Session, when set, supplies a live cookie to the scan client and is polled
	// during the scan to detect logout and re-authenticate. The CLI builds it
	// after login from --session-check-url / --login-success.
	Session *session.Session

	// SessionCheckInterval is how often the keepalive polls the canary. Zero
	// uses the session package default.
	SessionCheckInterval time.Duration

	// IAST — Interactive Application Security Testing. When enabled, vigil
	// starts a callback server and wraps DAST payloads with taint markers.
	// A deployed sensor (PHP/Node/Python) reports back when a marker reaches
	// a dangerous sink, upgrading the finding confidence to "confirmed".
	EnableIAST       bool   // Start the IAST callback server during the scan
	IASTCallbackAddr string // Listen address for the callback server (default :7880)

	// WSTG gap-fill detectors
	EnableFmtStr       bool   // Format-string injection (WSTG-INJT-13)
	EnableSessTimeout  bool   // Session timeout check (WSTG-SESS-07)
	EnableAutocomplete bool   // Password autocomplete audit (WSTG-ATHN-05)
	EnableSensitiveURL bool   // Credentials/tokens in URL query strings (CWE-598)
	EnableWeakPwd      bool   // Weak password policy probe (WSTG-ATHN-07)
	EnableDupReg       bool   // Duplicate registration probe (WSTG-IDNT-02)
	RegistrationURL    string // Registration/signup URL for weak-pwd and dup-reg probes
	EnableDefaultCreds bool   // Well-known default credential probe on LoginURL (WSTG-ATHN-02); off by default, intrusive

	// OnFinding is called for each finding as it's discovered (real-time UI).
	OnFinding func(f *core.Finding)

	// OOBServer is a self-hosted interactsh server; empty means the public
	// ones. OOBToken authenticates to it and is never logged or serialized.
	OOBServer string
	OOBToken  string `json:"-" yaml:"-"`
}

// DefaultInternalConfig returns a reasonable default configuration.
func DefaultInternalConfig() *InternalScanConfig {
	return &InternalScanConfig{
		EnableSQLi:            true,
		EnableXSS:             true,
		EnableCMDI:            true,
		EnableSSRF:            true,
		EnableLFI:             true,
		EnableXXE:             true,
		EnableTechScan:        true,
		EnableOOB:             true, // OOB enabled by default - runs async to not block main scan
		EnableNoSQL:           true,
		EnableSSTI:            true,
		EnableIDOR:            true,
		EnableBAC:             true,  // gated at runtime on AuthA being present
		EnableJWT:             false, // JWT requires token extraction, disable by default
		EnableRedirect:        true,
		EnableCORS:            true,
		EnableCRLF:            true,
		EnableLDAP:            true,
		EnableXPath:           true,
		EnableHeaderInj:       true,
		EnableCSTI:            true,
		EnableRFI:             true,
		EnableJNDI:            true,
		EnableSecHeaders:      true,
		EnableExposure:        true,
		EnableCloud:           true,
		EnableSubTakeover:     false, // Requires subdomain list
		EnableTLS:             true,
		EnableAuth:            false, // Requires login URL
		EnableGraphQL:         true,
		EnableSmuggling:       true,
		EnableBehavior:        true,
		EnableLogInj:          true,
		EnableFileUpload:      true,
		EnableVerbTamper:      true,
		EnablePathNorm:        true,
		EnableRaceCond:        false, // Aggressive, sends many parallel requests
		EnableCSVInj:          true,
		EnableWS:              true,
		EnableHostHdr:         true,
		EnableOAuth:           true,
		EnableJSDep:           true,
		EnableDataExposure:    true,
		EnableAdminPath:       true,
		EnableAPIVersion:      true,
		EnableRateLimit:       false, // off by default — burst probe is mildly load-bearing
		EnableContentType:     true,
		EnableSSE:             true,
		EnableGRPCReflect:     true,
		EnableH2Reset:         false, // off by default — sends raw H/2 frames
		EnableH2Continue:      false, // off by default — bounded CONTINUATION-frame burst
		EnableH2MadeReset:     false, // off by default — bounded server-reset burst
		EnableCSRF:            true,
		EnableTabnabbing:      true,
		EnableCSPT:            true,  // read-only: fetches page + linked scripts, static JS analysis
		EnableReDoS:           false, // off by default — adds latency on every regex-shaped param
		EnablePromptInj:       true,
		EnableXSLT:            true,
		EnableSAMLInj:         true,
		EnableORMLeak:         true,
		EnableTypeJuggling:    true,
		EnableDepConfusion:    true,
		EnableTokenEntropy:    true,
		EnableCacheDeception:  true,
		EnableCachePoisoning:  false, // off by default — injects headers into shared caches; can poison real user traffic on production CDNs
		EnableCSSInj:          true,
		EnableDeser:           true,
		EnableDOMClobber:      true,
		EnableEmailInj:        true,
		EnableHPP:             true,
		EnableHTMLInj:         true,
		EnableMassAssign:      false, // mutates state — opt-in via --no-mass-assign=false
		EnableProtoPollServer: false, // mutates request shape — opt-in
		EnableSecondOrder:     true,
		EnableSSI:             true,
		EnableStorage:         true,
		EnablePostMsg:         true, // requires Chrome — no-op when unavailable
		EnableXSLeaks:         true,
		EnableJWTAdvanced:     true,  // no-op without JWTAdvancedToken — safe everywhere
		EnableGraphQLAdvanced: true,  // no-op when the response is not GraphQL-shaped — safe everywhere
		EnableHTTP2Desync:     false, // off by default — sends raw TCP desync payloads
		EnableCacheKey:        true,
		EnableAuthBypass403:   true,  // self-gates on 401/403 baseline; harmless on public URLs
		EnableHTTP2Race:       false, // off — sends a burst of state-changing requests
		HTTP2RaceMethod:       "POST",
		EnableGraphQLDoS:      true,  // self-gates on GraphQL response shape; harmless on non-GraphQL URLs
		EnableJKUAbuse:        true,  // no-op without JWTAdvancedToken and an OOB client — safe everywhere
		EnableSameSiteLax:     true,  // read-only cookie inspection; GET-logout probing stays opt-in via SameSiteLaxProbeGET
		EnableWAFDetect:       true,  // single passive GET, info-severity findings used as context for downstream payload selection
		EnableXFS:             true,  // single passive GET, computes clickjacking exposure from headers + body
		EnableIISTilde:        true,  // 6 cheap GETs; auto no-op on non-IIS hosts via the differential
		EnableSameSiteScript:  true,  // pure DNS lookups; no HTTP cost on the target
		EnableLongPwdDoS:      false, // off by default — sends a 100k-char password POST and may trip account lockouts
		EnableVHostEnum:       false, // off by default — issues up to 150 requests with rotated Host headers
		VHostMaxRequests:      150,
		EnableESI:             true,  // 6 payloads × N params; gated on URL having params at all
		EnableSolrInject:      true,  // ConfirmedSolrOnly gates RCE payloads behind an error-pattern fingerprint
		EnablePHPInject:       true,  // ConfirmedPHPOnly gates high-impact sinks behind a PHP fingerprint
		EnableJavaReflect:     true,  // ConfirmedJavaOnly gates RCE payloads behind a Java fingerprint
		EnableNodeJSInject:    true,  // ConfirmedNodeOnly gates RCE payloads; supports time-blind sleep
		EnableArgInject:       true,  // per-binary error patterns confirm flag landed in argv
		EnableFileOps:         false, // off by default — sends file create/delete/tamper payloads that can modify files on vulnerable targets
		EnableRSCInject:       true,  // gated on RSC fingerprint; auto no-op on non-Next.js targets
		EnableWebAuthn:        true,  // probes the curated CommonEndpoints wordlist (cheap; auto no-op on hosts without /webauthn or /api/passkey)
		EnableHTTP3Desync:     true,  // single passive HEAD; auto no-op on hosts without Alt-Svc
		EnableCSPAudit:        true,  // 1-2 GETs; complements secheaders with policy-shape analysis
		EnableCookieToss:      true,  // single GET; passive Set-Cookie audit, no risk
		EnableWebhookSig:      true,  // probes the curated wordlist of /webhook-shaped paths; off-by-default endpoints stay 404

		EnableTimingEnum:       true,
		EnablePasswordReset:    true,
		EnableSessionLifecycle: true,
		EnableOAuthFlow:        true,
		EnableDNSRebinding:     true,
		EnableHTTP2Advanced:    false, // off — H/2 frame manipulation can be destructive
		EnableOpenAPISemantic:  true,
		// Wave-H default-on flags but no-op without URLs / tokens; safe everywhere.
		EnableSessionFixation: true,
		EnableStackTrace:      true,
		EnableMFABypass:       true,
		EnablePaddingOracle:   true,
		EnableDiscovery:       true,
		EnableStorageInj:      false, // Requires Chrome
		EnableDOMXSS:          true,  // Requires Chrome (no-op when unavailable)
		EnableProtoPoll:       true,  // Requires Chrome (no-op when unavailable)
		EnableDOMRedirect:     true,  // Requires Chrome (no-op when unavailable)
		HeadlessMaxBrowsers:   3,
		MaxPayloadsPerParam:   30,
		IncludeWAFBypass:      true,
		ParamConcurrency:      10,
		DetectorConcurrency:   3,
		EnableTimeBasedSQLi:   true,
		RequestTimeout:        10 * time.Second,
		OOBPollTimeout:        10 * time.Second,
		RateLimitPerSec:       20, // safe default; --rate overrides
		Verbose:               false,
		EnableFmtStr:          true,
		EnableSessTimeout:     true,
		EnableAutocomplete:    true,
		EnableSensitiveURL:    true,
		EnableWeakPwd:         false, // opt-in: submits to registration endpoint
		EnableDupReg:          false, // opt-in: submits to registration endpoint
	}
}
