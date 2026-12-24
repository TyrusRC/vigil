package cmd

import (
	"fmt"
	"net/url"
	"os"

	vigilhttp "github.com/TyrusRC/vigil/internal/http"
	"github.com/TyrusRC/vigil/internal/redact"
	"github.com/TyrusRC/vigil/internal/reporting"
	"github.com/TyrusRC/vigil/internal/scanner"
	"github.com/TyrusRC/vigil/internal/scope"
	"github.com/TyrusRC/vigil/internal/session"
)

// noRedact is --no-redact: keep credentials in reports.
var noRedact bool

// scanClient returns a client for requests the command sends itself, before and
// after the scan (probes, verification). It has the scan's scope, rate limit,
// proxy, TLS posture and User-Agent, so those requests are not an exception to
// what the operator configured. The caller adds headers and cookies.
func scanClient(sc *scope.Scope) *vigilhttp.Client {
	c := vigilhttp.NewClient().WithScope(sc).WithProxy(proxy).WithInsecure(insecure)
	if userAgent != "" {
		c.WithUserAgent(userAgent)
	}
	if ratePerSec > 0 {
		c.WithRateLimit(ratePerSec)
	}
	return c
}

// buildScope returns the scan's scope, or nil with --no-scope. Scope is ON by
// default: restrict traffic to the target host(s) so a scan never wanders
// off-target, and skip session-destroying paths. Operators broaden with
// --scope-host / --include-path. Cross-host detectors (cloud,
// subdomain-takeover, external APIs) and OOB callbacks use a separate unscoped
// client, so this does not block them.
func buildScope(targets []string) (*scope.Scope, error) {
	if noScope {
		if verbose {
			fmt.Fprintln(os.Stderr, "[*] Scope disabled (--no-scope): all hosts allowed")
		}
		return nil, nil
	}
	hosts := scopeHosts
	if len(hosts) == 0 {
		seen := map[string]bool{}
		for _, t := range targets {
			if u, e := url.Parse(t); e == nil && u.Hostname() != "" && !seen[u.Hostname()] {
				seen[u.Hostname()] = true
				hosts = append(hosts, u.Hostname())
			}
		}
	}
	sc, err := scope.New(hosts, includePaths, excludePaths, !noDefaultExcludes)
	if err != nil {
		return nil, fmt.Errorf("invalid scope: %w", err)
	}
	if verbose {
		fmt.Fprintf(os.Stderr, "[*] Scope: hosts=%v include=%v exclude=%v default-excludes=%v (--no-scope to disable)\n",
			hosts, includePaths, excludePaths, !noDefaultExcludes)
	}
	return sc, nil
}

// newRedactor collects every credential this scan was given or obtained.
func newRedactor(targets []string, headers map[string]string, cookies []string, live *session.Session) *redact.Redactor {
	secrets := []string{loginPass, envOOBToken, fileOOBToken}
	add := func(h map[string]string) {
		for k, v := range h {
			if vigilhttp.IsCredentialHeader(k) {
				secrets = append(secrets, v)
			}
		}
	}
	add(headers)
	for _, raw := range [][]string{authAHdr, authBHdr} {
		if h, err := parseHeaderArray(raw); err == nil {
			add(h)
		}
	}
	cookies = append(cookies, authACookie, authBCookie)
	if live != nil {
		add(live.Headers())
		cookies = append(cookies, live.Cookie())
	}
	return redact.New(cookies, secrets...).URLs(append([]string{proxy}, targets...)...)
}

// redactResult removes credentials from everything a report is built from.
func redactResult(result *scanner.ScanResult, r *redact.Redactor) {
	r.Findings(result.Findings)
	for i := range result.Targets {
		result.Targets[i] = r.Text(result.Targets[i])
	}
	for i := range result.Errors {
		result.Errors[i] = r.Text(result.Errors[i])
	}
	for i := range result.TargetStatus {
		t := &result.TargetStatus[i]
		t.URL = r.Text(t.URL)
		for j := range t.UntestedParameters {
			t.UntestedParameters[j] = r.Text(t.UntestedParameters[j])
		}
		for j := range t.Errors {
			t.Errors[j] = r.Text(t.Errors[j])
		}
	}
}

// engineInfo identifies this build in reports.
func engineInfo() reporting.Engine {
	return reporting.Engine{Name: "vigil", Version: currentVersion(), Commit: commit}
}
