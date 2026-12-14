package cmd

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	vigilhttp "github.com/TyrusRC/vigil/internal/http"
	"github.com/TyrusRC/vigil/internal/session"
)

// Flags shared with `vigil scan`.
var (
	sessionName     string // --session: load a saved session before scanning
	saveSessionName string // --save-session: save the live session after scanning

	// Token refresh: headers that expire or rotate during a scan.
	tokenURL    string // --token-url: JSON endpoint issuing a bearer token
	tokenBody   string // --token-body: JSON request body for it
	tokenPath   string // --token-path: dotted path of the token in the response
	tokenHeader string // --token-header: header carrying the token
	csrfURL     string // --csrf-url: page that exposes the current CSRF token
	csrfHeader  string // --csrf-header: header carrying the CSRF token
	csrfPattern string // --csrf-pattern: regexp whose first group is the token
)

var sessionCmd = &cobra.Command{
	Use:   "session",
	Short: "Manage saved login sessions",
	Long: `Manage login sessions saved by 'vigil scan --save-session NAME'.

A saved session holds the cookies and headers captured at login, never the
password. It is bound to the host it was saved for and stored in
~/.vigil/sessions with owner-only permissions, encrypted with AES-256-GCM
(key: ~/.vigil/session.key, or the passphrase in VIGIL_SESSION_KEY; see
'vigil session key'). Reuse it with
'vigil scan --session NAME', so a long engagement logs in once.`,
}

var sessionListCmd = &cobra.Command{
	Use:   "list",
	Short: "List saved sessions",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		st, err := openSessionStore()
		if err != nil {
			return err
		}
		all, err := st.List()
		if err != nil {
			return err
		}
		if len(all) == 0 {
			fmt.Fprintln(cmd.OutOrStdout(), "No saved sessions. Create one with: vigil scan <url> --login-url ... --save-session NAME")
			return nil
		}
		tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tHOST\tSAVED\tAGE")
		for _, s := range all {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", s.Name, s.Host, s.SavedAt.Local().Format("2006-01-02 15:04"), sessionAge(s.SavedAt))
		}
		return tw.Flush()
	},
}

var sessionShowCmd = &cobra.Command{
	Use:   "show NAME",
	Short: "Show a saved session (values are masked)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		st, err := openSessionStore()
		if err != nil {
			return err
		}
		s, err := st.Load(args[0], "")
		if err != nil {
			return err
		}
		out := cmd.OutOrStdout()
		fmt.Fprintf(out, "Name:   %s\nHost:   %s\nSaved:  %s (%s)\n", s.Name, s.Host, s.SavedAt.Local().Format(time.RFC3339), sessionAge(s.SavedAt))
		if s.LoginURL != "" {
			fmt.Fprintf(out, "Login:  %s\n", s.LoginURL)
		}
		for _, c := range strings.Split(s.Cookies, ";") {
			if c = strings.TrimSpace(c); c != "" {
				name, _, _ := strings.Cut(c, "=")
				fmt.Fprintf(out, "Cookie: %s=%s\n", name, maskSecret(c[len(name):]))
			}
		}
		names := make([]string, 0, len(s.Headers))
		for k := range s.Headers {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			fmt.Fprintf(out, "Header: %s: %s\n", k, maskSecret(s.Headers[k]))
		}
		return nil
	},
}

var sessionRmCmd = &cobra.Command{
	Use:     "rm NAME",
	Aliases: []string{"delete"},
	Short:   "Delete a saved session",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		st, err := openSessionStore()
		if err != nil {
			return err
		}
		if err := st.Delete(args[0]); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Deleted session %q\n", args[0])
		return nil
	},
}

var sessionKeyCmd = &cobra.Command{
	Use:   "key",
	Short: "Show where the session encryption key lives and how to back it up",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		out := cmd.OutOrStdout()
		if os.Getenv(session.KeyEnv) != "" {
			fmt.Fprintf(out, "Sessions are encrypted with the passphrase in %s.\nBack that passphrase up (a password manager); vigil does not store it.\n", session.KeyEnv)
			return nil
		}
		dir, err := session.DefaultDir()
		if err != nil {
			return err
		}
		fp, err := session.KeyFingerprint(dir)
		if err != nil {
			fmt.Fprintf(out, "No key yet: it is created the first time a session is saved (%s).\n", session.KeyFile(dir))
			return nil
		}
		fmt.Fprintf(out, "Key file:    %s\nFingerprint: %s\n\nBack up this file (it opens every saved session; keep it private, mode 0600).\nWithout it saved sessions cannot be read and you log in again; nothing else is lost.\nTo move sessions to another machine copy %s and the sessions directory together.\n", session.KeyFile(dir), fp, session.KeyFile(dir))
		return nil
	},
}

func init() {
	sessionCmd.AddCommand(sessionListCmd, sessionShowCmd, sessionRmCmd, sessionKeyCmd)
	rootCmd.AddCommand(sessionCmd)
}

func openSessionStore() (*session.Store, error) {
	dir, err := session.DefaultDir()
	if err != nil {
		return nil, err
	}
	return session.NewStore(dir), nil
}

// maskSecret keeps the first two characters and the length so a session can be
// recognised without printing a live credential.
func maskSecret(v string) string {
	v = strings.TrimPrefix(strings.TrimSpace(v), "=")
	if len(v) <= 4 {
		return "****"
	}
	return v[:2] + strings.Repeat("*", min(len(v)-2, 12)) + fmt.Sprintf(" (%d chars)", len(v))
}

func sessionAge(t time.Time) string {
	d := time.Since(t).Round(time.Minute)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

// applySavedSession loads --session and merges it under what the command line
// gave: an explicit --cookie or -H always wins over the saved value.
func applySavedSession(name, target, cookieArg string, headerMap map[string]string) (string, error) {
	st, err := openSessionStore()
	if err != nil {
		return cookieArg, err
	}
	host, err := session.HostOf(target)
	if err != nil {
		return cookieArg, err
	}
	saved, err := st.Load(name, host)
	if err != nil {
		return cookieArg, err
	}
	for k, v := range saved.Headers {
		if _, set := headerMap[k]; !set {
			headerMap[k] = v
		}
	}
	return mergeCookies(saved.Cookies, cookieArg), nil
}

// warnIfSessionExpired probes the canary with the loaded session and warns when
// it no longer looks authenticated, so the operator is not scanning as an
// anonymous user without knowing. A failed probe is not treated as expiry.
func warnIfSessionExpired(ctx context.Context, canary, cookie string, headerMap map[string]string, insecure bool) bool {
	if canary == "" || cookie == "" && len(headerMap) == 0 {
		return true
	}
	client := vigilhttp.NewClient().WithHeaders(headerMap).WithInsecure(insecure).WithTimeout(15 * time.Second)
	s := session.New(cookie, nil, canary, loginSuccess)
	if !s.Alive(ctx, client.WithCookieSource(s.Cookie)) {
		fmt.Fprintf(os.Stderr, "[!] Saved session looks expired (%s no longer shows a logged-in page). Log in again with --login-url and --save-session.\n", canary)
		return false
	}
	return true
}

// buildRefreshers turns --token-* and --csrf-* into header refreshers.
func buildRefreshers() ([]session.HeaderRefresh, error) {
	var out []session.HeaderRefresh
	client := &http.Client{Timeout: 30 * time.Second, Transport: loginTransport()}
	if tokenURL != "" {
		tr := session.TokenRequest{URL: tokenURL, Body: tokenBody, Path: tokenPath, Header: tokenHeader}
		r, err := session.NewTokenRefresh(client, tr)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if csrfURL != "" {
		r, err := session.NewCSRFRefresh(client, csrfURL, csrfHeader, csrfPattern)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// saveLiveSession stores the session as it is at the end of the scan. After a
// re-authentication the live cookie differs from the one the scan started with,
// so the latest one is saved.
func saveLiveSession(name, target, cookie string, headerMap map[string]string) error {
	st, err := openSessionStore()
	if err != nil {
		return err
	}
	host, err := session.HostOf(target)
	if err != nil {
		return err
	}
	headers := make(map[string]string, len(headerMap))
	for k, v := range headerMap {
		headers[k] = v
	}
	return st.Save(session.Saved{Name: name, Host: host, Cookies: cookie, Headers: headers, LoginURL: loginURL})
}

// hasAuthorization reports whether the request headers carry credentials.
func hasAuthorization(headers map[string]string) bool {
	for k := range headers {
		if strings.EqualFold(k, "Authorization") {
			return true
		}
	}
	return false
}
