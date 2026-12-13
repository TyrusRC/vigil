// Package checklist maps scan findings onto the test cases of the security
// standards checklist (github.com/TyrusRC/security-industry-standards-checklist),
// so a scan can fill the checklist's status column.
//
// The mapping is an overlap of identifiers: a test is marked Fail when a finding
// shares a WSTG id with it (or, failing that, a CWE id). That is indicative, not
// proof, and the output says which identifier matched.
package checklist

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/TyrusRC/vigil/internal/core"
)

// Status of one checklist test after a scan.
const (
	StatusFail        = "Fail"
	StatusNoFinding   = "No finding"
	StatusManual      = "Manual"
	automatedTestType = "Automated"
)

// Domains maps a short name to its directory under data/.
var Domains = map[string]string{
	"web": "01-web",
	"api": "02-api",
}

// Test is one checklist test case (only the fields the mapping needs).
type Test struct {
	ID       string   `yaml:"id"`
	Title    string   `yaml:"title"`
	Severity string   `yaml:"severity"`
	Type     typeList `yaml:"test_type"`
	Refs     struct {
		WSTG []string `yaml:"wstg"`
		CWE  []string `yaml:"cwe"`
	} `yaml:"refs"`
}

// typeList accepts both a YAML list and a single comma-separated string, since
// the checklist data uses both forms.
type typeList []string

func (t *typeList) UnmarshalYAML(node *yaml.Node) error {
	var list []string
	if err := node.Decode(&list); err == nil {
		*t = list
		return nil
	}
	var one string
	if err := node.Decode(&one); err != nil {
		return err
	}
	for _, p := range strings.Split(one, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*t = append(*t, p)
		}
	}
	return nil
}

func (t Test) automated() bool {
	for _, v := range t.Type {
		if v == automatedTestType {
			return true
		}
	}
	return false
}

// Result is the outcome for one test.
type Result struct {
	Test     Test
	Status   string
	Basis    string   // the identifier that matched, e.g. "WSTG-INJT-05"
	Findings []string // distinct finding types that matched
	Count    int
}

// Load reads every test for the given domains from a checklist checkout.
func Load(dir string, domains []string) ([]Test, error) {
	var tests []Test
	for _, d := range domains {
		sub, ok := Domains[d]
		if !ok {
			return nil, fmt.Errorf("unknown domain %q (want web or api)", d)
		}
		files, err := filepath.Glob(filepath.Join(dir, "data", sub, "*.yaml"))
		if err != nil {
			return nil, err
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("no test files in %s: is --dir a security-industry-standards-checklist checkout?", filepath.Join(dir, "data", sub))
		}
		sort.Strings(files)
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			var batch []Test
			if err := yaml.Unmarshal(data, &batch); err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			tests = append(tests, batch...)
		}
	}
	return tests, nil
}

// Evaluate maps findings onto tests.
func Evaluate(tests []Test, findings core.Findings) []Result {
	byWSTG := map[string][]*core.Finding{}
	byCWE := map[string][]*core.Finding{}
	for _, f := range findings {
		if f == nil {
			continue
		}
		for _, id := range f.WSTG {
			byWSTG[id] = append(byWSTG[id], f)
		}
		for _, id := range f.CWE {
			byCWE[id] = append(byCWE[id], f)
		}
	}

	results := make([]Result, 0, len(tests))
	for _, t := range tests {
		r := Result{Test: t}
		matched, basis := match(t.Refs.WSTG, byWSTG)
		if len(matched) == 0 {
			matched, basis = match(t.Refs.CWE, byCWE)
		}
		switch {
		case len(matched) > 0:
			r.Status, r.Basis = StatusFail, basis
			r.Findings, r.Count = distinctTypes(matched), len(matched)
		case t.automated():
			r.Status = StatusNoFinding
		default:
			r.Status = StatusManual
		}
		results = append(results, r)
	}
	return results
}

func match(ids []string, index map[string][]*core.Finding) ([]*core.Finding, string) {
	var out []*core.Finding
	var used []string
	seen := map[*core.Finding]bool{}
	for _, id := range ids {
		for _, f := range index[id] {
			if !seen[f] {
				seen[f] = true
				out = append(out, f)
			}
		}
		if len(index[id]) > 0 {
			used = append(used, id)
		}
	}
	return out, strings.Join(used, " ")
}

func distinctTypes(fs []*core.Finding) []string {
	set := map[string]bool{}
	for _, f := range fs {
		set[f.Type] = true
	}
	out := make([]string, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Summary counts results by status.
func Summary(results []Result) map[string]int {
	m := map[string]int{}
	for _, r := range results {
		m[r.Status]++
	}
	return m
}
