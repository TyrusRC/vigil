// Package session keeps an authenticated scan alive. It holds the current
// cookie behind a lock, detects when the target logs the scanner out, and
// re-authenticates — so authenticated probes do not silently degrade to
// unauthenticated, the classic source of false negatives on the highest-value
// classes. http.Client reads the live cookie through WithCookieSource, so one
// re-auth updates every client that shares the source.
package session

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/TyrusRC/vigil/internal/http"
)

// ReauthFunc performs a fresh login and returns the new cookie string.
type ReauthFunc func(ctx context.Context) (string, error)

// Session is a live, re-authenticating scan session.
type Session struct {
	mu        sync.RWMutex
	cookie    string
	reauths   int
	reauth    ReauthFunc
	canaryURL string // an authenticated-only URL used to detect logout
	marker    string // substring present only while authenticated (e.g. --login-success)

	refreshers []HeaderRefresh
	headers    map[string]string // live headers from the refreshers
	refreshes  int
}

// New builds a Session. cookie is the initial login cookie, reauth re-runs the
// login, canaryURL is an authenticated-only URL to poll, and marker is a string
// present in its response only while authenticated. Keepalive is a no-op unless
// both canaryURL and reauth are set.
func New(cookie string, reauth ReauthFunc, canaryURL, marker string) *Session {
	return &Session{cookie: cookie, reauth: reauth, canaryURL: canaryURL, marker: marker}
}

// Cookie returns the current session cookie. It is the callback for
// http.Client.WithCookieSource.
func (s *Session) Cookie() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cookie
}

// AddRefresh registers a refresher for headers that expire or rotate during a
// scan (bearer token, CSRF token). Call it before the scan starts.
func (s *Session) AddRefresh(r HeaderRefresh) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshers = append(s.refreshers, r)
}

// Headers returns a copy of the live refreshed headers. It is the callback for
// http.Client.WithHeaderSource.
func (s *Session) Headers() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.headers) == 0 {
		return nil
	}
	out := make(map[string]string, len(s.headers))
	for k, v := range s.headers {
		out[k] = v
	}
	return out
}

// Refreshes reports how many header refreshes succeeded.
func (s *Session) Refreshes() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.refreshes
}

// RefreshHeaders runs every refresher and stores the results. A failed
// refresher keeps its previous value and its error is joined into the result,
// so one broken endpoint does not drop the other tokens.
func (s *Session) RefreshHeaders(ctx context.Context) error {
	s.mu.RLock()
	refreshers, cookie := s.refreshers, s.cookie
	s.mu.RUnlock()
	var errs []error
	for _, r := range refreshers {
		got, err := r(ctx, cookie)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		s.mu.Lock()
		if s.headers == nil {
			s.headers = map[string]string{}
		}
		for k, v := range got {
			s.headers[k] = v
		}
		s.refreshes++
		s.mu.Unlock()
	}
	return errors.Join(errs...)
}

// Reauths reports how many times the session was re-authenticated.
func (s *Session) Reauths() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.reauths
}

// Alive fetches the canary URL and reports whether the session still shows an
// authenticated state. With no canary it assumes alive. A transport error is
// not treated as a logout (it is not evidence of one).
func (s *Session) Alive(ctx context.Context, client *http.Client) bool {
	if s.canaryURL == "" {
		return true
	}
	resp, err := client.Get(ctx, s.canaryURL)
	if err != nil || resp == nil {
		return true
	}
	return s.authenticated(resp)
}

// authenticated decides from a canary response whether the session is still
// logged in. Only 401 is treated as a definitive logout signal — 403 is
// ambiguous (could be role-based access on a valid session). With a marker
// set, its presence decides. Without a marker, a login-looking final URL or
// Location header is a logout. The canary URL should return 200 when the
// session is authenticated.
func (s *Session) authenticated(resp *http.Response) bool {
	if resp.StatusCode == 401 {
		return false
	}
	if s.marker != "" {
		return strings.Contains(resp.Body, s.marker)
	}
	if looksLikeLogin(resp.URL) {
		return false
	}
	if loc := resp.Headers["Location"]; loc != "" && looksLikeLogin(loc) {
		return false
	}
	return true
}

func looksLikeLogin(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "login") || strings.Contains(l, "signin") ||
		strings.Contains(l, "sign-in") || strings.Contains(l, "/auth")
}

// Reauth re-runs login and swaps in the new cookie, returning it.
func (s *Session) Reauth(ctx context.Context) (string, error) {
	if s.reauth == nil {
		return s.Cookie(), nil
	}
	cookie, err := s.reauth(ctx)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.cookie = cookie
	s.reauths++
	s.mu.Unlock()
	return cookie, nil
}

// Keepalive polls the canary every interval until ctx is cancelled, and
// re-authenticates when the session has dropped. onEvent, when non-nil, receives
// a human-readable note on each re-auth or failure. It is a no-op without both a
// canary and a reauth function, unless header refreshers are registered.
func (s *Session) Keepalive(ctx context.Context, client *http.Client, interval time.Duration, onEvent func(string)) {
	s.mu.RLock()
	hasRefresh := len(s.refreshers) > 0
	s.mu.RUnlock()
	canWatch := s.canaryURL != "" && s.reauth != nil
	if !canWatch && !hasRefresh {
		return
	}
	if interval <= 0 {
		interval = 60 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if canWatch && !s.Alive(ctx, client) {
				if _, err := s.Reauth(ctx); err != nil {
					if onEvent != nil {
						onEvent("session expired and re-authentication failed: " + err.Error())
					}
					continue
				}
				if onEvent != nil {
					onEvent("session expired mid-scan; re-authenticated")
				}
			}
			// Tokens rotate or expire independently of the cookie, so refresh
			// them every tick, not only after a logout.
			if hasRefresh {
				if err := s.RefreshHeaders(ctx); err != nil && onEvent != nil {
					onEvent("token refresh failed: " + err.Error())
				}
			}
		}
	}
}
