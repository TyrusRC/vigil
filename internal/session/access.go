package session

import (
	"context"

	"github.com/TyrusRC/vigil/internal/http"
)

// Getter fetches a URL. It lets AccessRequired run against any client.
type Getter func(ctx context.Context, url string) (*http.Response, error)

// similarBody is how close (as a ratio of lengths) an anonymous page must be to
// the logged-in one to count as the same page.
const similarBody = 0.8

// AccessRequired reports whether url needs a login: it fetches the page with
// the session (authed) and without it (anon). A page is public when the
// anonymous request gets a 2xx page about as large as the logged-in one; it
// needs a login when anonymous gets 401/403, a login redirect, or a clearly
// different page. A failed request is not evidence either way, so ok is false.
func AccessRequired(ctx context.Context, authed, anon Getter, url string) (required, ok bool) {
	withSession, err := authed(ctx, url)
	if err != nil || withSession == nil {
		return false, false
	}
	without, err := anon(ctx, url)
	if err != nil || without == nil {
		return false, false
	}
	switch {
	case without.StatusCode == 401 || without.StatusCode == 403:
		return true, true
	case without.StatusCode >= 300 && without.StatusCode < 400:
		return looksLikeLogin(without.Headers["Location"]) || withSession.StatusCode < 300, true
	case looksLikeLogin(without.URL) && !looksLikeLogin(withSession.URL):
		return true, true
	case without.StatusCode >= 400:
		return withSession.StatusCode < 400, true
	}
	return !sameSize(len(withSession.Body), len(without.Body)), true
}

func sameSize(a, b int) bool {
	if a == 0 || b == 0 {
		return a == b
	}
	lo, hi := float64(a), float64(b)
	if lo > hi {
		lo, hi = hi, lo
	}
	return lo/hi >= similarBody
}
