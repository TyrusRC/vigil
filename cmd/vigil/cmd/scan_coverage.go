package cmd

import (
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"

	"github.com/TyrusRC/vigil/internal/analysis"
	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/scanner"
)

// printCoverageSummary prints what was tested, what was skipped, and why.
// This makes a zero-flag scan trustworthy: the result is never silently
// incomplete — the user sees exactly what coverage they got.
// repeatedTypeMin is how often a finding type must recur to get a summary line.
const repeatedTypeMin = 3

func printCoverageSummary(result *scanner.ScanResult, cfg *scanner.InternalScanConfig, cov scanner.CoverageSummary, endedByTimeout bool, targets []string) {
	w := os.Stderr

	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Coverage Summary")
	fmt.Fprintln(w, "────────────────")

	// Targets and findings
	fmt.Fprintf(w, "  Targets scanned:    %d\n", len(result.Targets))
	findingCounts := result.Findings.CountBySeverity()
	total := result.Findings.Count()
	fmt.Fprintf(w, "  Findings:           %d total", total)
	if total > 0 {
		sevOrder := []core.Severity{core.SeverityCritical, core.SeverityHigh, core.SeverityMedium, core.SeverityLow, core.SeverityInfo}
		parts := []string{}
		for _, sev := range sevOrder {
			if c, ok := findingCounts[sev]; ok && c > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", c, string(sev)))
			}
		}
		fmt.Fprintf(w, " (%s)", strings.Join(parts, ", "))
	}
	fmt.Fprintln(w, "")
	for _, g := range analysis.RepeatedTypes(result.Findings, repeatedTypeMin) {
		fmt.Fprintf(w, "    repeated:         %s x%d (%s)\n", g.Type, g.Count, summarizeNames(g.Subjects, 4))
	}

	// Tools run
	fmt.Fprintf(w, "  Tools run:          %d", result.ToolsRun)
	if result.ToolsSkipped > 0 {
		fmt.Fprintf(w, " (%d skipped — binary not on PATH)", result.ToolsSkipped)
	}
	fmt.Fprintln(w, "")

	// Active detector classes
	active, skippedOpt, skippedNoURL := classifyCoverage(cfg)
	fmt.Fprintf(w, "  Detector classes:   %d active\n", len(active))

	// Skipped: opt-in (destructive)
	if len(skippedOpt) > 0 {
		fmt.Fprintf(w, "  Skipped (opt-in):   %s\n", strings.Join(skippedOpt, ", "))
	}

	// Skipped: no URL provided
	if len(skippedNoURL) > 0 {
		fmt.Fprintf(w, "  Skipped (no URL):   %s\n", strings.Join(skippedNoURL, ", "))
	}

	printParameterCoverage(w, cov, endedByTimeout, targets)

	// Errors
	if len(result.Errors) > 0 {
		fmt.Fprintf(w, "  Errors:             %d\n", len(result.Errors))
	}

	fmt.Fprintln(w, "")
}

// detectorClass maps an InternalScanConfig toggle to the name users see in
// coverage output and pass to --skip / --list-detectors.
type detectorClass struct {
	field   string // bool field on scanner.InternalScanConfig
	name    string // user-facing class name
	optIn   bool   // true = destructive or load-bearing, needs explicit opt-in
	needURL string // non-empty = needs this URL field to be set
}

// detectorClasses is the single registry of detector classes.
var detectorClasses = []detectorClass{
	{"EnableSQLi", "sqli", false, ""},
	{"EnableXSS", "xss", false, ""},
	{"EnableCMDI", "cmdi", false, ""},
	{"EnableSSRF", "ssrf", false, ""},
	{"EnableLFI", "lfi", false, ""},
	{"EnableXXE", "xxe", false, ""},
	{"EnableNoSQL", "nosql", false, ""},
	{"EnableSSTI", "ssti", false, ""},
	{"EnableIDOR", "idor", false, ""},
	{"EnableBAC", "bac", false, ""},
	{"EnableJWT", "jwt", false, ""},
	{"EnableRedirect", "open-redirect", false, ""},
	{"EnableCORS", "cors", false, ""},
	{"EnableCRLF", "crlf", false, ""},
	{"EnableLDAP", "ldap", false, ""},
	{"EnableXPath", "xpath", false, ""},
	{"EnableHeaderInj", "header-injection", false, ""},
	{"EnableCSTI", "csti", false, ""},
	{"EnableRFI", "rfi", false, ""},
	{"EnableJNDI", "jndi", false, ""},
	{"EnableSecHeaders", "security-headers", false, ""},
	{"EnableExposure", "exposure", false, ""},
	{"EnableCloud", "cloud", false, ""},
	{"EnableTLS", "tls", false, ""},
	{"EnableDOMXSS", "dom-xss", false, ""},
	{"EnableDOMRedirect", "dom-redirect", false, ""},
	{"EnableProtoPoll", "client-proto-pollution", false, ""},
	{"EnablePostMsg", "postmessage", false, ""},
	{"EnableGraphQL", "graphql", false, ""},
	{"EnableSmuggling", "smuggling", false, ""},
	{"EnableBehavior", "behavior", false, ""},
	{"EnableLogInj", "log-injection", false, ""},
	{"EnableFileUpload", "file-upload", false, ""},
	{"EnableVerbTamper", "verb-tamper", false, ""},
	{"EnablePathNorm", "path-normalization", false, ""},
	{"EnableCSVInj", "csv-injection", false, ""},
	{"EnableHostHdr", "host-header", false, ""},
	{"EnableOAuth", "oauth", false, ""},
	{"EnableJSDep", "js-dependency-audit", false, ""},
	{"EnableDataExposure", "data-exposure", false, ""},
	{"EnableAdminPath", "admin-path", false, ""},
	{"EnableAPIVersion", "api-version", false, ""},
	{"EnableContentType", "content-type", false, ""},
	{"EnableSSE", "sse", false, ""},
	{"EnableGRPCReflect", "grpc-reflect", false, ""},
	{"EnableCSRF", "csrf", false, ""},
	{"EnableTabnabbing", "tabnabbing", false, ""},
	{"EnableCSPT", "cspt", false, ""},
	{"EnablePromptInj", "prompt-injection", false, ""},
	{"EnableXSLT", "xslt", false, ""},
	{"EnableSAMLInj", "saml", false, ""},
	{"EnableORMLeak", "orm-leak", false, ""},
	{"EnableTypeJuggling", "type-juggling", false, ""},
	{"EnableDepConfusion", "dep-confusion", false, ""},
	{"EnableTokenEntropy", "token-entropy", false, ""},
	{"EnableCacheDeception", "cache-deception", false, ""},
	{"EnableCSSInj", "css-injection", false, ""},
	{"EnableDeser", "deserialization", false, ""},
	{"EnableDOMClob", "dom-clobber", false, ""},
	{"EnableEmailInj", "email-injection", false, ""},
	{"EnableHPP", "hpp", false, ""},
	{"EnableHTMLInj", "html-injection", false, ""},
	{"EnableSecondOrder", "second-order", false, ""},
	{"EnableSSI", "ssi", false, ""},
	{"EnableStorage", "session-mgmt", false, ""},
	{"EnableStoredXSS", "stored-xss", false, ""},
	{"EnableSessionFixation", "session-fixation", false, ""},
	{"EnableStackTrace", "stack-trace", false, ""},
	{"EnablePaddingOracle", "padding-oracle", false, ""},

	// Opt-in (destructive or load-bearing)
	{"EnableRaceCond", "race-condition", true, ""},
	{"EnableCachePoisoning", "cache-poisoning", true, ""},
	{"EnableMassAssign", "mass-assignment", true, ""},
	{"EnableProtoPollServer", "proto-pollution-server", true, ""},
	{"EnableRateLimit", "rate-limit-probe", true, ""},
	{"EnableH2Reset", "h2-rapid-reset", true, ""},
	{"EnableH2Continue", "h2-continuation", true, ""},
	{"EnableH2MadeReset", "h2-madeyoureset", true, ""},
	{"EnableReDoS", "redos", true, ""},

	// Needs a URL
	{"EnableAuth", "auth", false, "LoginURL"},
	{"EnableTimingEnum", "timing-enum", false, "LoginURL"},
	{"EnablePasswordReset", "password-reset", false, "PasswordResetURL"},
	{"EnableSessionLifecycle", "session-lifecycle", false, "RefreshURL"},
	{"EnableOAuthFlow", "oauth-flow", false, "OAuthAuthzURL"},
	{"EnableDNSRebinding", "dns-rebinding", false, "DNSRebindingHost"},
	{"EnableMFABypass", "mfa-bypass", false, "MFASubmitURL"},
	{"EnableSubTakeover", "subdomain-takeover", false, ""},
}

// classifyCoverage reads the InternalScanConfig and reports which
// detector classes are active, which are off because they're opt-in
// (destructive/load-bearing), and which are off because they need a
// URL the user didn't provide.
func classifyCoverage(cfg *scanner.InternalScanConfig) (active, skippedOpt, skippedNoURL []string) {
	v := reflect.ValueOf(cfg).Elem()
	for _, e := range detectorClasses {
		field := v.FieldByName(e.field)
		if !field.IsValid() || field.Kind() != reflect.Bool {
			continue
		}
		if field.Bool() {
			active = append(active, e.name)
		} else if e.optIn {
			skippedOpt = append(skippedOpt, e.name)
		} else if e.needURL != "" {
			urlField := v.FieldByName(e.needURL)
			if urlField.IsValid() && urlField.Kind() == reflect.String && urlField.String() == "" {
				skippedNoURL = append(skippedNoURL, e.name)
			}
		}
	}

	sort.Strings(active)
	sort.Strings(skippedOpt)
	sort.Strings(skippedNoURL)
	return
}

// maxListedParams bounds how many untested parameter names are printed.
const maxListedParams = 8

// printParameterCoverage says how many parameters were tested and names the
// ones that were not, so an incomplete scan is never mistaken for a clean one.
func printParameterCoverage(w io.Writer, cov scanner.CoverageSummary, endedByTimeout bool, targets []string) {
	if cov.TestedParams == 0 && len(cov.DroppedParams) == 0 && len(cov.PendingParams) == 0 {
		return
	}
	if total := cov.TestedParams + len(cov.PendingParams) + len(cov.DroppedParams); total > cov.TestedParams {
		fmt.Fprintf(w, "  Parameters tested:  %d of %d", cov.TestedParams, total)
	} else {
		fmt.Fprintf(w, "  Parameters tested:  %d", cov.TestedParams)
	}
	if endedByTimeout {
		fmt.Fprint(w, "  (scan ended at its time limit)")
	}
	fmt.Fprintln(w, "")
	untested := append(append([]string{}, cov.PendingParams...), cov.DroppedParams...)
	if len(untested) == 0 {
		return
	}
	fmt.Fprintf(w, "  NOT tested:         %d parameter(s): %s\n", len(untested), summarizeNames(untested, maxListedParams))
	if len(targets) == 1 {
		fmt.Fprintf(w, "  Next step:          vigil scan %s -t 30m   (more time), or narrow with --param NAME\n", targets[0])
	}
}

// summarizeNames joins up to limit names and notes how many were left out.
func summarizeNames(names []string, limit int) string {
	shown := make([]string, 0, limit)
	for i, n := range names {
		if i == limit {
			break
		}
		shown = append(shown, shortenName(n, maxNameWidth))
	}
	if len(names) <= limit {
		return strings.Join(shown, ", ")
	}
	return fmt.Sprintf("%s, and %d more", strings.Join(shown, ", "), len(names)-limit)
}

// maxNameWidth keeps one long value (a URL) from stretching a summary line.
const maxNameWidth = 40

// shortenName cuts s to at most width characters, marking the cut with "...".
func shortenName(s string, width int) string {
	r := []rune(s)
	if len(r) <= width {
		return s
	}
	return string(r[:width-3]) + "..."
}
