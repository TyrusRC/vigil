// Package nucleirun runs signed Nuclei templates with the embedded Nuclei
// engine. This file decides which templates may run at all; run.go runs them.
package nucleirun

import (
	_ "embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Level is how much of the official template bundle a run covers.
type Level string

// Levels. Custom covers what Maximum does and is meant for use with the
// severity and tag filters.
const (
	Light    Level = "light"
	Standard Level = "standard"
	Maximum  Level = "maximum"
	Custom   Level = "custom"
)

var allHTTPDirs = []string{
	"http/cnvd", "http/cves", "http/exposed-panels", "http/exposures", "http/iot",
	"http/miscellaneous", "http/misconfiguration", "http/takeovers", "http/technologies",
	"http/vulnerabilities",
}

// LevelDirs returns the parts of the official bundle a level runs.
func LevelDirs(level Level, protocol string) ([]string, error) {
	if !slices.Contains([]Level{Light, Standard, Maximum, Custom}, level) {
		return nil, fmt.Errorf("unknown level %q (light, standard, maximum, custom)", level)
	}
	switch {
	case protocol == "dns" || protocol == "ssl":
		return []string{protocol}, nil
	case protocol != "http":
		return nil, fmt.Errorf("unknown protocol %q (http, dns, ssl)", protocol)
	case level == Light:
		return []string{"http/exposures", "http/technologies"}, nil
	case level == Standard:
		return []string{"http/cves", "http/exposures", "http/technologies"}, nil
	}
	return allHTTPDirs, nil
}

// excludedTags mark templates that flood, fuzz, log in with default
// credentials, or change or run something on the target. They never run.
var excludedTags = []string{
	"dos", "fuzz", "intrusive", "instrusive", "bruteforce", "brute-force", "default-login",
	"rce", "cmdi", "code-injection", "ssti", "deserialization", "fileupload", "file-upload",
	"smuggling", "desync", "prototype-pollution", "creds-stuffing",
}

//go:embed denied-templates.txt
var deniedList string

// ParseIDList reads one id per line; "#" starts a comment.
func ParseIDList(text string) []string {
	var ids []string
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line != "" {
			ids = append(ids, line)
		}
	}
	return ids
}

// Filter selects templates.
type Filter struct {
	Protocol string // http, dns or ssl
	// Severities and Tags, when set, keep only matching templates.
	Severities []string
	Tags       []string
	// ExcludeTags and DenyIDs add to the built-in lists; they cannot shrink them.
	ExcludeTags []string
	DenyIDs     []string
	// AllowOOB keeps templates that wait for an out-of-band callback.
	AllowOOB bool
	// AllowPOST keeps templates with requests other than GET and HEAD, which
	// can change data on the target.
	AllowPOST bool
	// Excluded, when set, rejects a template that requests such a path.
	Excluded func(path string) bool
}

// Template is one selected file.
type Template struct {
	ID       string
	Path     string
	Severity string
}

var (
	idPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,200}$`)
	// What the templates' tags cannot be trusted to say: a request that
	// writes, a file upload, or a matcher that waits for a command's output or
	// delay. These err towards dropping.
	intrusiveContent = []*regexp.Regexp{
		regexp.MustCompile(`(?im)^[ \t]*(- )?method:[ \t]*["']?(put|delete|patch|\{\{)`),
		regexp.MustCompile(`(?im)^[ \t]+(- )?["']?(put|delete|patch) +(/|\{\{)`),
		regexp.MustCompile(`(?i)filename=\\?"`),
		regexp.MustCompile(`(?i)uid=(\[|\\+d|\(|0)|(^|[^a-z])gid=|duration(_[0-9]+)? *>=?`),
		regexp.MustCompile(`gid=`),
	}
	httpBase = regexp.MustCompile(`^(\{\{BaseURL\}\}|\{\{RootURL\}\}|\{\{Scheme\}\}://\{\{Hostname\}\})([/?]|$)`)
	// @Host: moves the connection; a plain Host header does not. The engine
	// lets the value sit on a following line, so every line naming it must be
	// exactly one that keeps the target.
	hostAnnotation = regexp.MustCompile(`(?i)@host\b`)
	targetHost     = regexp.MustCompile(`^[ \t]*@Host:[ \t]*((https?|\{\{Scheme\}\})://)?\{\{Hostname\}\}[ \t\r]*$`)
	// A flow script that could point the requests elsewhere or open its own
	// connections.
	foreignFlow = regexp.MustCompile("[\"'`](BaseURL|RootURL|Hostname|Scheme)[\"'`]|(^|[^A-Za-z_])require([^A-Za-z_]|$)|is(UDP)?PortOpen")
)

// Protocol sections a template may hold, by the protocol being run.
var sectionsOf = map[string][]string{"http": {"http", "requests"}, "dns": {"dns"}, "ssl": {"ssl"}}

var foreignSections = []string{
	"http", "requests", "dns", "ssl", "tcp", "network", "code", "javascript", "headless",
	"file", "websocket", "whois", "workflows",
}

type document struct {
	ID            string         `yaml:"id"`
	SelfContained bool           `yaml:"self-contained"`
	Flow          string         `yaml:"flow"`
	Variables     map[string]any `yaml:"variables"`
	Info          struct {
		Severity string    `yaml:"severity"`
		Tags     yaml.Node `yaml:"tags"`
	} `yaml:"info"`
	HTTP     []httpRequest `yaml:"http"`
	Requests []httpRequest `yaml:"requests"`
	DNS      []struct {
		Name      string   `yaml:"name"`
		Resolvers []string `yaml:"resolvers"`
		Trace     bool     `yaml:"trace"`
	} `yaml:"dns"`
	SSL []struct {
		Address string `yaml:"address"`
	} `yaml:"ssl"`
}

type httpRequest struct {
	Method    string `yaml:"method"`
	Unsafe    bool   `yaml:"unsafe"`
	Redirects bool   `yaml:"redirects"`
	// Pipeline and Race send without waiting for the rate limit.
	Pipeline bool           `yaml:"pipeline"`
	Race     bool           `yaml:"race"`
	Path     []string       `yaml:"path"`
	Raw      []string       `yaml:"raw"`
	Payloads map[string]any `yaml:"payloads"`
}

// Check returns the template in data, or why it must not run. It does not
// verify the signature: the engine does.
func (f Filter) Check(data []byte) (Template, error) {
	var sections map[string]yaml.Node
	var doc document
	if err := yaml.Unmarshal(data, &sections); err != nil {
		return Template{}, fmt.Errorf("not YAML: %w", err)
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return Template{}, fmt.Errorf("unexpected shape: %w", err)
	}
	if !idPattern.MatchString(doc.ID) {
		return Template{}, fmt.Errorf("no usable id")
	}
	tmpl := Template{ID: doc.ID, Severity: strings.ToLower(doc.Info.Severity)}
	for _, id := range append(ParseIDList(deniedList), f.DenyIDs...) {
		if strings.EqualFold(id, doc.ID) {
			return tmpl, fmt.Errorf("denied id")
		}
	}

	tags := tagsOf(doc.Info.Tags)
	if len(tags) == 0 {
		return tmpl, fmt.Errorf("no tags to judge it by")
	}
	for _, tag := range tags {
		if slices.Contains(excludedTags, tag) || slices.Contains(f.ExcludeTags, tag) {
			return tmpl, fmt.Errorf("excluded tag %q", tag)
		}
	}

	speaks := false
	for _, key := range foreignSections {
		if _, ok := sections[key]; !ok {
			continue
		}
		if !slices.Contains(sectionsOf[f.Protocol], key) {
			return tmpl, fmt.Errorf("uses protocol %q", key)
		}
		speaks = true
	}
	if !speaks {
		return tmpl, fmt.Errorf("not a %s template", f.Protocol)
	}
	if doc.SelfContained {
		return tmpl, fmt.Errorf("self-contained: it chooses its own targets")
	}
	for _, rule := range intrusiveContent {
		if rule.Match(data) {
			return tmpl, fmt.Errorf("writes to the target or runs a command")
		}
	}
	if !f.AllowOOB && strings.Contains(string(data), "interactsh") {
		return tmpl, fmt.Errorf("needs an out-of-band server")
	}
	if err := f.confined(doc); err != nil {
		return tmpl, err
	}
	if !f.AllowPOST && !readOnly(append(doc.HTTP, doc.Requests...)) {
		return tmpl, fmt.Errorf("sends more than GET and HEAD")
	}

	if len(f.Severities) > 0 && !slices.Contains(f.Severities, tmpl.Severity) {
		return tmpl, fmt.Errorf("severity not selected")
	}
	if len(f.Tags) > 0 && !slices.ContainsFunc(tags, func(t string) bool { return slices.Contains(f.Tags, t) }) {
		return tmpl, fmt.Errorf("tag not selected")
	}
	return tmpl, nil
}

// confined rejects a template that could talk to anything but its target.
func (f Filter) confined(doc document) error {
	if foreignFlow.MatchString(doc.Flow) {
		return fmt.Errorf("flow script can change where requests go")
	}
	if redefinesTarget(doc.Variables) {
		return fmt.Errorf("redefines the target")
	}
	for _, req := range append(doc.HTTP, doc.Requests...) {
		if redefinesTarget(req.Payloads) {
			return fmt.Errorf("redefines the target")
		}
		// The engine's raw client follows these even with redirects off.
		if req.Unsafe && req.Redirects {
			return fmt.Errorf("follows redirects off the target")
		}
		if req.Pipeline || req.Race {
			return fmt.Errorf("escapes the rate limit")
		}
		for _, p := range req.Path {
			m := httpBase.FindStringSubmatch(p)
			if m == nil {
				return fmt.Errorf("path %q does not start at the target", p)
			}
			if err := f.checkPath(p[len(m[1]):], doc.Variables, req.Payloads); err != nil {
				return err
			}
		}
		for _, raw := range req.Raw {
			for _, line := range strings.Split(raw, "\n") {
				if hostAnnotation.MatchString(line) && !targetHost.MatchString(line) {
					return fmt.Errorf("raw request names another host")
				}
			}
			for _, line := range strings.Split(raw, "\n") {
				fields := strings.Fields(line)
				if len(fields) < 2 || strings.HasPrefix(fields[0], "@") {
					continue
				}
				target := fields[1]
				if strings.Contains(target, "://") || strings.HasPrefix(target, "//") {
					return fmt.Errorf("raw request line names a host")
				}
				// A placeholder may hold spaces, so take all up to the version.
				if i := strings.LastIndex(line, " HTTP/"); i >= 0 {
					_, target, _ = strings.Cut(strings.TrimSpace(line[:i]), " ")
				}
				if err := f.checkPath(strings.TrimSpace(target), doc.Variables, req.Payloads); err != nil {
					return err
				}
				break
			}
		}
	}
	for _, q := range doc.DNS {
		if !strings.HasSuffix(strings.TrimSuffix(q.Name, "."), "{{FQDN}}") || len(q.Resolvers) > 0 || q.Trace {
			return fmt.Errorf("dns query is not about the target")
		}
	}
	for _, q := range doc.SSL {
		if q.Address != "" && q.Address != "{{Host}}:{{Port}}" {
			return fmt.Errorf("ssl address %q is not the target", q.Address)
		}
	}
	return nil
}

// readOnly reports whether every request uses GET or HEAD.
func readOnly(requests []httpRequest) bool {
	safe := func(method string) bool {
		return method == "" || strings.EqualFold(method, "GET") || strings.EqualFold(method, "HEAD")
	}
	for _, req := range requests {
		if len(req.Raw) == 0 && !safe(req.Method) {
			return false
		}
		for _, raw := range req.Raw {
			first := true
			for _, line := range strings.Split(raw, "\n") {
				fields := strings.Fields(line)
				if len(fields) < 2 || strings.HasPrefix(fields[0], "@") {
					continue
				}
				// The first line, and any request piggybacked behind it.
				if (first || requestLine.MatchString(line)) && !safe(fields[0]) {
					return false
				}
				first = false
			}
		}
	}
	return true
}

var (
	requestLine = regexp.MustCompile(`^[A-Z]+ \S+ HTTP/\d`)
	placeholder = regexp.MustCompile(`\{\{([^{}]*)\}\}|§([^§]*)§`)
	// Values that name the target or are random: they cannot spell a path.
	harmless = regexp.MustCompile(`^(BaseURL|RootURL|Hostname|Host|Port|Scheme|interactsh-url|randstr(_\d+)?|(to_lower\(|to_upper\()?rand_[a-z_]+\(.*)$`)
)

// maxExpansions bounds how many paths one template path may stand for.
const maxExpansions = 2000

// checkPath rejects a path that is excluded, as written or with any value of
// its placeholders. A placeholder whose values are not in the template (a
// payload file, an extracted or computed value) cannot be judged, so the
// template is rejected too.
func (f Filter) checkPath(path string, variables, payloads map[string]any) error {
	if f.Excluded == nil {
		return nil
	}
	todo, n := []string{path}, 0
	depth := map[string]int{}
	for len(todo) > 0 {
		p := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if n++; n > maxExpansions {
			return fmt.Errorf("too many paths to check against the exclusions")
		}
		at := placeholder.FindStringSubmatchIndex(p)
		if at == nil {
			if f.Excluded(p) {
				return fmt.Errorf("requests an excluded path")
			}
			continue
		}
		name := strings.TrimSpace(placeholder.ReplaceAllString(p[at[0]:at[1]], "$1$2"))
		var values []string
		switch v, ok := payloads[name]; {
		case ok:
			values = literals(v) // none for a string: it names a file
		case harmless.MatchString(name):
			values = []string{"x"}
		default:
			if text, ok := variables[name].(string); ok {
				values = []string{text}
			} else {
				values = literals(variables[name])
			}
		}
		// A value that names itself would never end.
		if depth[name]++; len(values) == 0 || depth[name] > maxExpansions {
			return fmt.Errorf("path cannot be checked against the exclusions")
		}
		for _, v := range values {
			todo = append(todo, p[:at[0]]+v+p[at[1]:])
		}
	}
	return nil
}

// literals returns the values written out in v: a scalar or a list of them. A
// string payload is the name of a file.
func literals(v any) []string {
	switch v := v.(type) {
	case []any:
		var out []string
		for _, item := range v {
			s := literals(item)
			if s == nil {
				if text, ok := item.(string); ok {
					s = []string{text}
				}
			}
			if s == nil {
				return nil
			}
			out = append(out, s...)
		}
		return out
	case int, bool, float64:
		return []string{fmt.Sprint(v)}
	}
	return nil
}

func lower(values []string) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = strings.ToLower(strings.TrimSpace(v))
	}
	return out
}

func redefinesTarget(values map[string]any) bool {
	for name := range values {
		switch name {
		case "BaseURL", "RootURL", "Hostname", "Scheme":
			return true
		}
	}
	return false
}

func tagsOf(node yaml.Node) []string {
	var raw []string
	switch node.Kind {
	case yaml.ScalarNode:
		raw = strings.Split(node.Value, ",")
	case yaml.SequenceNode:
		for _, item := range node.Content {
			raw = append(raw, item.Value)
		}
	}
	var tags []string
	for _, t := range raw {
		if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
			tags = append(tags, t)
		}
	}
	return tags
}

// Selection is what Select chose and what it left out.
type Selection struct {
	Templates []Template
	// Dropped counts the rejected files by reason.
	Dropped map[string]int
}

var quoted = regexp.MustCompile(` "[^"]*"`)

// Select walks the roots (files or directories) and returns the templates that
// may run. Unreadable roots are an error; rejected files are only counted.
func (f Filter) Select(roots []string) (Selection, error) {
	sel := Selection{Dropped: map[string]int{}}
	f.Severities, f.Tags, f.ExcludeTags = lower(f.Severities), lower(f.Tags), lower(f.ExcludeTags)
	if _, ok := sectionsOf[f.Protocol]; !ok {
		return sel, fmt.Errorf("unknown protocol %q (http, dns, ssl)", f.Protocol)
	}
	seen := map[string]bool{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			ext := filepath.Ext(path)
			// Symlinks are not followed: the roots are what was vetted.
			if !entry.Type().IsRegular() || (ext != ".yaml" && ext != ".yml") || seen[path] {
				return nil
			}
			seen[path] = true
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			tmpl, reason := f.Check(data)
			if reason != nil {
				sel.Dropped[quoted.ReplaceAllString(reason.Error(), "")]++
				return nil
			}
			tmpl.Path = path
			sel.Templates = append(sel.Templates, tmpl)
			return nil
		})
		if err != nil {
			return sel, fmt.Errorf("templates %s: %w", root, err)
		}
	}
	return sel, nil
}
