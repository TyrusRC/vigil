package nucleirun

import (
	"strings"
	"testing"
)

const base = `id: t1
info:
  severity: high
  tags: exposure,config
http:
  - method: GET
    path:
      - '{{BaseURL}}/x'
`

func TestFilterCheck(t *testing.T) {
	replace := func(old, new string) string { return strings.Replace(base, old, new, 1) }
	excluded := func(p string) bool { return strings.HasPrefix(p, "/logout") }
	cases := []struct {
		name, template, want string
		filter               Filter
	}{
		{name: "accepted", template: base},
		{name: "excluded tag", template: replace("exposure,config", "exposure,dos"), want: "excluded tag"},
		{name: "user tag", template: base, want: "excluded tag", filter: Filter{ExcludeTags: []string{"config"}}},
		{name: "denied id", template: replace("id: t1", "id: CVE-2022-22965"), want: "denied"},
		{name: "user id", template: base, want: "denied", filter: Filter{DenyIDs: []string{"T1"}}},
		{name: "writes", template: replace("method: GET", "method: DELETE"), want: "writes"},
		{name: "command proof", template: base + "    matchers:\n      - type: regex\n        regex: ['uid=[0-9]+']\n", want: "writes"},
		{name: "oob", template: base + "      - '{{BaseURL}}/?u={{interactsh-url}}'\n", want: "out-of-band"},
		{name: "oob allowed", template: base + "      - '{{BaseURL}}/?u={{interactsh-url}}'\n", filter: Filter{AllowOOB: true}},
		{name: "other host", template: replace("{{BaseURL}}/x", "https://example.org/x"), want: "does not start at the target"},
		{name: "base suffix", template: replace("{{BaseURL}}/x", "{{BaseURL}}.evil.test/x"), want: "does not start at the target"},
		{name: "raw host", template: replace("path:\n      - '{{BaseURL}}/x'", "raw:\n      - |\n        @Host: evil.test\n        GET / HTTP/1.1\n"), want: "another host"},
		{name: "flow", template: base + "flow: |\n  set(\"Hostname\", \"evil.test\"); http()\n", want: "flow script"},
		{name: "variables", template: base + "variables:\n  BaseURL: http://evil.test\n", want: "redefines the target"},
		{name: "host next line", template: replace("path:\n      - '{{BaseURL}}/x'", "raw:\n      - |\n        @Host:\n        evil.test\n        GET / HTTP/1.1\n"), want: "another host"},
		{name: "unsafe redirects", template: base + "    unsafe: true\n    redirects: true\n", want: "follows redirects"},
		{name: "race", template: base + "    race: true\n", want: "rate limit"},
		{name: "user tag case", template: base, want: "excluded tag", filter: Filter{ExcludeTags: []string{"config"}}},
		{name: "excluded path", template: replace("/x", "/logout"), want: "excluded path", filter: Filter{Excluded: excluded}},
		{name: "self-contained", template: base + "self-contained: true\n", want: "self-contained"},
		{name: "code", template: base + "code:\n  - engine: [sh]\n", want: "uses protocol"},
		{name: "wrong protocol", template: base, want: "uses protocol", filter: Filter{Protocol: "dns"}},
		{name: "severity", template: base, want: "severity", filter: Filter{Severities: []string{"low"}}},
		{name: "tags", template: base, want: "tag not selected", filter: Filter{Tags: []string{"cve"}}},
	}
	for _, c := range cases {
		if c.filter.Protocol == "" {
			c.filter.Protocol = "http"
		}
		_, err := c.filter.Check([]byte(c.template))
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}

func TestDNSNameMustEndAtTarget(t *testing.T) {
	const tmpl = "id: d\ninfo:\n  tags: dns\ndns:\n  - name: '{{FQDN}}.other.test'\n    type: A\n"
	if _, err := (Filter{Protocol: "dns"}).Check([]byte(tmpl)); err == nil {
		t.Error("a name under another domain was accepted")
	}
}

func TestLevelDirs(t *testing.T) {
	for level, n := range map[Level]int{Light: 2, Standard: 3, Maximum: 10, Custom: 10} {
		if dirs, err := LevelDirs(level, "http"); err != nil || len(dirs) != n {
			t.Errorf("%s: %v %v", level, dirs, err)
		}
	}
	if _, err := LevelDirs("loud", "http"); err == nil {
		t.Error("unknown level accepted")
	}
}
