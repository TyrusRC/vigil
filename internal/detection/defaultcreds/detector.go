// Package defaultcreds probes a login form for well-known default or weak
// credential pairs (WSTG-ATHN-02). Off by default: trying credentials against
// a real login endpoint is an active, intrusive check, unlike the read-only
// detectors that run by default.
package defaultcreds

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/url"
	"time"

	"github.com/TyrusRC/vigil/internal/auth"
	"github.com/TyrusRC/vigil/internal/core"
)

// Pairs are the credential pairs tried, in order, stopping at the first
// success. Kept short and well-known; this is not a brute-force wordlist.
var Pairs = [][2]string{
	{"admin", "admin"},
	{"admin", "password"},
	{"admin", "admin123"},
	{"admin", "123456"},
	{"administrator", "administrator"},
	{"root", "root"},
	{"root", "toor"},
	{"test", "test"},
	{"guest", "guest"},
	{"demo", "demo"},
}

// controlUsername/controlPassword are credentials no real account should
// have, used to learn whether this login form grants a session to anyone who
// submits it (some apps hand out a cookie regardless of validity). When the
// control itself "succeeds", a candidate succeeding proves nothing, so no
// finding is reported.
const (
	controlUsername = "vigil_nonexistent_user_8f3a2c"
	controlPassword = "vigil_control_password_9d4b1e"
)

// Options configures how the login form is reached.
type Options struct {
	ProxyURL string
	Insecure bool
	Timeout  time.Duration
	// NewClient, when set, builds the client for each attempt instead of the
	// fields above. The scanner uses it to keep attempts behind its scope and
	// rate limit.
	NewClient func() *http.Client
}

// transport builds a plain net/http.Transport honoring the scan's
// proxy/insecure settings, mirroring loginTransport in cmd/vigil/cmd/login.go.
func (o Options) transport() *http.Transport {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: o.Insecure}, //nolint:gosec // operator opt-in via --insecure
	}
	if o.ProxyURL != "" {
		if pu, err := url.Parse(o.ProxyURL); err == nil && pu.Scheme != "" && pu.Host != "" {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return tr
}

// Detect tries each candidate pair against the login form at loginURL and
// reports the first one that establishes a session, unless the control
// attempt also establishes one. Each attempt uses its own cookie jar so
// earlier pairs cannot leave behind a session that makes a later, wrong pair
// look successful.
func Detect(ctx context.Context, loginURL string, opts Options) (*core.Finding, error) {
	newClient := func() *http.Client {
		if opts.NewClient != nil {
			return opts.NewClient()
		}
		timeout := opts.Timeout
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		return &http.Client{Timeout: timeout, Transport: opts.transport()}
	}

	if _, err := (auth.FormLogin{LoginURL: loginURL, Username: controlUsername, Password: controlPassword}).Do(ctx, newClient()); err == nil {
		return nil, nil // this form can't distinguish success from failure; don't guess
	}

	for _, pair := range Pairs {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		user, pass := pair[0], pair[1]
		if _, err := (auth.FormLogin{LoginURL: loginURL, Username: user, Password: pass}).Do(ctx, newClient()); err == nil {
			return buildFinding(loginURL, user, pass), nil
		}
	}
	return nil, nil
}

func buildFinding(loginURL, user, pass string) *core.Finding {
	f := core.NewFinding("Default Credentials", core.SeverityCritical)
	f.URL = loginURL
	f.Confidence = core.ConfidenceHigh
	f.Description = "The login form accepts a well-known default credential pair. A control attempt with a " +
		"credential pair invented for this scan was rejected, so this is not a login form that accepts anything."
	f.Evidence = "Accepted credentials: " + user + " / " + pass
	f.Remediation = "Remove or disable default accounts, and require every account to set a unique password on first use."
	f.Tool = "default-credentials-detector"
	f.WithOWASPMapping(
		[]string{"WSTG-ATHN-02"},
		[]string{"A07:2025"},
		[]string{"CWE-521", "CWE-1392"},
	)
	return f
}
