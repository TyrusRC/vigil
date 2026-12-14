package analysis

import (
	"sort"

	"github.com/TyrusRC/vigil/internal/core"
)

// Group is one finding type that repeats across a scan, for summaries.
type Group struct {
	Type  string
	Count int
	// Subjects are the parameters or locations that differ between the repeats
	// (for example the missing header names), in first-seen order, deduplicated.
	Subjects []string
}

// RepeatedTypes returns the finding types that occur at least minCount times,
// largest first. The findings themselves are never merged or dropped: this is
// only for a one-line summary ("Missing Security Header x10") that stops a
// repetitive class from burying the rest of the report.
func RepeatedTypes(findings core.Findings, minCount int) []Group {
	byType := map[string]*Group{}
	var order []string
	for _, f := range findings {
		if f == nil {
			continue
		}
		g, ok := byType[f.Type]
		if !ok {
			g = &Group{Type: f.Type}
			byType[f.Type] = g
			order = append(order, f.Type)
		}
		g.Count++
		if f.Parameter != "" && !contains(g.Subjects, f.Parameter) {
			g.Subjects = append(g.Subjects, f.Parameter)
		}
	}
	var out []Group
	for _, t := range order {
		if byType[t].Count >= minCount {
			out = append(out, *byType[t])
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
