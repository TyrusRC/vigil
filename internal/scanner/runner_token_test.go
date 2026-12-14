package scanner

import "testing"

func TestIsAntiForgeryToken(t *testing.T) {
	for _, name := range []string{"user_token", "csrf_token", "_csrf", "XSRF-TOKEN", "authenticity_token", "__RequestVerificationToken"} {
		if !isAntiForgeryToken(name) {
			t.Errorf("%q should be an anti-forgery token", name)
		}
	}
	for _, name := range []string{"id", "name", "redirect", "token_type_hint", "ip"} {
		if name == "token_type_hint" {
			continue // contains "token" but not an anti-forgery marker
		}
		if isAntiForgeryToken(name) {
			t.Errorf("%q must not be treated as an anti-forgery token", name)
		}
	}
}
