package techstack

import (
	"slices"
	"testing"
)

func cveIDs(name, version string) []string {
	var ids []string
	r := &DetectionResult{Technologies: []Technology{{Name: name, Version: version}}}
	for _, f := range CorrelateCVEs(r, "https://a.test/") {
		ids = append(ids, f.References[0][len("https://nvd.nist.gov/vuln/detail/"):])
	}
	return ids
}

func TestCorrelateCVEs_NeedsAnAffectedVersion(t *testing.T) {
	cases := []struct {
		name, version string
		want          []string
	}{
		{"Nginx", "", nil},
		{"Nginx", "unknown", nil},
		{"Nginx", "1.27.4", nil},
		{"Nginx", "1.20.1", []string{"CVE-2022-41741", "CVE-2024-7347"}},
		{"Nginx", "1.18.0", []string{"CVE-2021-23017", "CVE-2022-41741", "CVE-2024-7347"}},
		{"Nginx", "1.18", []string{"CVE-2021-23017", "CVE-2022-41741", "CVE-2024-7347"}}, // any 1.18.x is affected
		{"Drupal", "8", nil}, // 8.x was fixed at some point: cannot tell
		{"Drupal", "8.3.8", []string{"CVE-2018-7600"}},
		{"Drupal", "8.3.9", nil},
		{"Apache HTTP Server", "2.4.48-ubuntu", []string{"CVE-2023-25690", "CVE-2024-38476"}},
		{"Apache", "2.4.62", nil},
		{"Apache Struts", "2.5.10", []string{"CVE-2017-5638", "CVE-2023-50164"}},
		{"Apache Struts", "2.5.10.1", []string{"CVE-2023-50164"}},
		{"React", "18.2.0", nil}, // CVE-2025-29927 is a Next.js issue
		{"Next.js", "15.2.2", []string{"CVE-2025-29927"}},
		{"jQuery", "3.5.0", nil},
	}
	for _, c := range cases {
		if got := cveIDs(c.name, c.version); !slices.Equal(got, c.want) {
			t.Errorf("%s %q: got %v, want %v", c.name, c.version, got, c.want)
		}
	}
}

func TestCVEDatabaseRangesAreValid(t *testing.T) {
	for tech, entries := range techCVEDatabase {
		if techAlias(tech) != tech {
			t.Errorf("%q is unreachable: detected names map to %q", tech, techAlias(tech))
		}
		for _, e := range entries {
			if len(e.Affected) == 0 {
				t.Errorf("%s %s has no affected range", tech, e.ID)
			}
			for _, r := range e.Affected {
				if compareVersions(parseVersion(r.from), parseVersion(r.fixed)) >= 0 {
					t.Errorf("%s %s: bad range %v", tech, e.ID, r)
				}
			}
		}
	}
}
