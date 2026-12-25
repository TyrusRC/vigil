package zap

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// ZAP follows and attacks every link it finds, and a link can end the session or
// destroy something when it is merely requested. isDestructive recognises such
// paths, query strings and form bodies by their words. It adds to the scan's own
// excludes, and prefers to miss a page over deleting something.

// verbs also count at the start or end of a longer word: userdelete, logoutall.
var verbs = []string{
	"delete", "remove", "destroy", "purge", "uninstall", "deactivate", "disable", "terminate", "unsubscribe",
	"revoke", "invalidate", "truncate", "logout", "logoff", "signout", "signoff", "shutdown",
}

// shortVerbs are part of too many other words, so they count only alone.
var shortVerbs = []string{"del", "rm", "drop", "wipe", "erase", "kill", "flush", "clear", "cancel", "suspend", "ban", "trash", "expire", "poweroff", "reboot", "restart"}

// verbPairs are verbs in two words, in this order.
var verbPairs = [][2][]string{
	{{"log", "sign"}, {"out", "off"}},
	{{"shut"}, {"down"}},
	{{"end", "close", "stop"}, {"session", "sessions", "account", "accounts"}},
	{{"session", "sessions", "account", "accounts"}, {"end", "close", "stop"}},
	{{"reset"}, {"db", "database", "password", "passwords", "account", "all", "data"}},
	{{"db", "database", "password", "account", "data"}, {"reset"}},
}

var (
	humps = regexp.MustCompile(`([a-z0-9])([A-Z])`)    // userDelete
	caps  = regexp.MustCompile(`([A-Z]+)([A-Z][a-z])`) // XMLDelete
	word  = regexp.MustCompile(`[A-Za-z0-9]+`)
)

func isDestructive(text string) bool {
	for range 3 { // as sent, and decoded once or twice
		if hasVerb(text) {
			return true
		}
		decoded := unescape(text)
		if decoded == text {
			return false
		}
		text = decoded
	}
	return false
}

var escaped = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// unescape decodes what can be decoded: one stray % must not hide the rest.
func unescape(s string) string {
	return escaped.ReplaceAllStringFunc(s, func(e string) string {
		if d, err := url.PathUnescape(e); err == nil {
			return d
		}
		return e
	})
}

func hasVerb(text string) bool {
	split := humps.ReplaceAllString(caps.ReplaceAllString(text, "$1 $2"), "$1 $2")
	// The unsplit text too: "LogOut" is one word there, "deLete" as well.
	return matches(words(split)) || matches(words(text))
}

func words(s string) []string { return word.FindAllString(strings.ToLower(s), -1) }

func matches(ws []string) bool {
	for i, w := range ws {
		if slices.Contains(shortVerbs, w) {
			return true
		}
		for _, v := range verbs {
			if strings.HasPrefix(w, v) || strings.HasSuffix(w, v) {
				return true
			}
		}
		if i == 0 {
			continue
		}
		for _, p := range verbPairs {
			if slices.Contains(p[0], ws[i-1]) && slices.Contains(p[1], w) {
				return true
			}
		}
	}
	return false
}
