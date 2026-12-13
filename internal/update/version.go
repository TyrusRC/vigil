// Package update checks GitHub releases for a newer vigil and replaces the
// running binary with a checksum-verified download.
package update

import (
	"strconv"
	"strings"
)

// parseVersion reads "v1.2.3" or "1.2.3-rc1" into numeric parts. Pre-release
// and build suffixes are ignored; ok is false for anything that is not a
// dotted number (for example "dev").
func parseVersion(s string) (parts [3]int, ok bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	fields := strings.Split(s, ".")
	if len(fields) == 0 || len(fields) > 3 {
		return parts, false
	}
	for i, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 {
			return parts, false
		}
		parts[i] = n
	}
	return parts, true
}

// IsNewer reports whether latest is a higher release than current. An
// unparseable current version (a dev build) is never considered outdated, so
// developers are not nagged.
func IsNewer(current, latest string) bool {
	cur, ok := parseVersion(current)
	if !ok {
		return false
	}
	lat, ok := parseVersion(latest)
	if !ok {
		return false
	}
	for i := range cur {
		if lat[i] != cur[i] {
			return lat[i] > cur[i]
		}
	}
	return false
}
