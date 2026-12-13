package analysis

import (
	"net/url"
	"sort"
	"strings"

	"github.com/TyrusRC/vigil/internal/core"
)

// maxEvidenceURLs bounds the sample URLs kept per threat.
const maxEvidenceURLs = 5

// riskScore weights: severity × confidence, scaled to 0–100.
func riskScore(f *core.Finding) float64 {
	sev := map[core.Severity]float64{
		core.SeverityCritical: 10, core.SeverityHigh: 8, core.SeverityMedium: 5,
		core.SeverityLow: 2, core.SeverityInfo: 0.5,
	}[f.Severity]
	conf := map[core.Confidence]float64{
		core.ConfidenceConfirmed: 1.0, core.ConfidenceHigh: 0.9,
		core.ConfidenceMedium: 0.7, core.ConfidenceLow: 0.4,
	}[f.Confidence]
	if conf == 0 {
		conf = 0.5
	}
	score := sev * conf * 10
	if f.Verified {
		score *= 1.1
	}
	if score > 100 {
		score = 100
	}
	return score
}

// hostOf returns scheme-less host[:port] of rawURL, or rawURL if unparseable.
func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return rawURL
	}
	return strings.ToLower(u.Host)
}

// pathOf returns the URL path ("/" when empty).
func pathOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Path == "" {
		return "/"
	}
	return u.Path
}

// ---------------------------------------------------------------- threat model

// Threat groups findings of one class on one host.
type Threat struct {
	Host      string        `json:"host"`
	Class     string        `json:"class"`
	Stride    []string      `json:"stride"`
	Stage     Stage         `json:"stage"`
	Technique string        `json:"technique"`
	Severity  core.Severity `json:"severity"`
	Risk      float64       `json:"risk"`
	Count     int           `json:"count"`
	URLs      []string      `json:"urls"`
	CWE       []string      `json:"cwe,omitempty"`
	Types     []string      `json:"types"`
	Mitigate  string        `json:"mitigation"`
}

// StrideBucket summarises one STRIDE category.
type StrideBucket struct {
	Category string        `json:"category"`
	Count    int           `json:"count"`
	Severity core.Severity `json:"severity"`
	Risk     float64       `json:"risk"`
	Classes  []string      `json:"classes"`
}

// Asset is a host with its endpoints and aggregate risk.
type Asset struct {
	Host      string  `json:"host"`
	Endpoints int     `json:"endpoints"`
	Findings  int     `json:"findings"`
	Risk      float64 `json:"risk"`
}

// ThreatModel is the STRIDE view of a scan.
type ThreatModel struct {
	Assets  []Asset        `json:"assets"`
	Stride  []StrideBucket `json:"stride"`
	Threats []Threat       `json:"threats"`
}

// aggregateRisk combines scores so many findings raise risk without exceeding
// 100: it is the max score plus a diminishing contribution from the rest.
func aggregateRisk(scores []float64) float64 {
	if len(scores) == 0 {
		return 0
	}
	sort.Sort(sort.Reverse(sort.Float64Slice(scores)))
	total := scores[0]
	for i, s := range scores[1:] {
		total += s / float64(4*(i+2)) // 1/8, 1/12, 1/16 …
	}
	if total > 100 {
		total = 100
	}
	return total
}

func worse(a, b core.Severity) core.Severity {
	if b.Score() > a.Score() {
		return b
	}
	return a
}

// BuildThreatModel derives the STRIDE threat model from findings.
func BuildThreatModel(findings core.Findings) ThreatModel {
	type key struct{ host, class string }
	type acc struct {
		t      Threat
		scores []float64
		urls   map[string]bool
		types  map[string]bool
		cwes   map[string]bool
		best   float64
	}
	threats := map[key]*acc{}
	type hostAcc struct {
		endpoints map[string]bool
		findings  int
		scores    []float64
	}
	hosts := map[string]*hostAcc{}

	for _, f := range findings {
		if f == nil {
			continue
		}
		cls := Classify(f.Type, f.CWE)
		host := hostOf(f.URL)
		score := riskScore(f)

		h := hosts[host]
		if h == nil {
			h = &hostAcc{endpoints: map[string]bool{}}
			hosts[host] = h
		}
		h.endpoints[pathOf(f.URL)] = true
		h.findings++
		h.scores = append(h.scores, score)

		k := key{host, cls.Name}
		a := threats[k]
		if a == nil {
			a = &acc{
				t: Threat{Host: host, Class: cls.Name, Stride: cls.Stride, Stage: cls.Stage,
					Technique: cls.Technique, Severity: f.Severity, Mitigate: cls.Mitigate},
				urls: map[string]bool{}, types: map[string]bool{}, cwes: map[string]bool{},
			}
			threats[k] = a
		}
		a.t.Count++
		a.t.Severity = worse(a.t.Severity, f.Severity)
		a.scores = append(a.scores, score)
		a.urls[f.URL] = true
		a.types[f.Type] = true
		for _, c := range f.CWE {
			a.cwes[c] = true
		}
		if f.Remediation != "" && score >= a.best {
			a.t.Mitigate, a.best = f.Remediation, score
		}
	}

	model := ThreatModel{Assets: []Asset{}, Stride: []StrideBucket{}, Threats: []Threat{}}
	for _, a := range threats {
		a.t.Risk = aggregateRisk(a.scores)
		a.t.URLs = firstN(sortedKeys(a.urls), maxEvidenceURLs)
		a.t.Types = sortedKeys(a.types)
		a.t.CWE = sortedKeys(a.cwes)
		model.Threats = append(model.Threats, a.t)
	}
	sort.Slice(model.Threats, func(i, j int) bool {
		if model.Threats[i].Risk != model.Threats[j].Risk {
			return model.Threats[i].Risk > model.Threats[j].Risk
		}
		return model.Threats[i].Host+model.Threats[i].Class < model.Threats[j].Host+model.Threats[j].Class
	})

	for host, h := range hosts {
		model.Assets = append(model.Assets, Asset{Host: host, Endpoints: len(h.endpoints), Findings: h.findings, Risk: aggregateRisk(h.scores)})
	}
	sort.Slice(model.Assets, func(i, j int) bool {
		if model.Assets[i].Risk != model.Assets[j].Risk {
			return model.Assets[i].Risk > model.Assets[j].Risk
		}
		return model.Assets[i].Host < model.Assets[j].Host
	})

	buckets := map[string]*StrideBucket{}
	for _, cat := range StrideOrder {
		buckets[cat] = &StrideBucket{Category: cat, Severity: core.SeverityInfo, Classes: []string{}}
	}
	seen := map[string]map[string]bool{}
	for _, t := range model.Threats {
		for _, cat := range t.Stride {
			b := buckets[cat]
			b.Count += t.Count
			b.Severity = worse(b.Severity, t.Severity)
			if t.Risk > b.Risk {
				b.Risk = t.Risk
			}
			if seen[cat] == nil {
				seen[cat] = map[string]bool{}
			}
			if !seen[cat][t.Class] {
				seen[cat][t.Class] = true
				b.Classes = append(b.Classes, t.Class)
			}
		}
	}
	for _, cat := range StrideOrder {
		model.Stride = append(model.Stride, *buckets[cat])
	}
	return model
}

// ------------------------------------------------------------------ attack map

// Node kinds in the attack map.
const (
	KindHost     = "host"
	KindEndpoint = "endpoint"
	KindParam    = "param"
	KindThreat   = "threat"
)

// Node is a vertex of the attack-surface graph.
type Node struct {
	ID       string        `json:"id"`
	Kind     string        `json:"kind"`
	Label    string        `json:"label"`
	Severity core.Severity `json:"severity,omitempty"`
	Risk     float64       `json:"risk"`
	Count    int           `json:"count"`
	Stage    Stage         `json:"stage,omitempty"`
}

// Edge connects two nodes (parent → child).
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Step is one stage of an attack path.
type Step struct {
	Stage     Stage         `json:"stage"`
	Class     string        `json:"class"`
	Technique string        `json:"technique"`
	Severity  core.Severity `json:"severity"`
	URL       string        `json:"url"`
	Parameter string        `json:"parameter,omitempty"`
	Title     string        `json:"title"`
}

// Path is a plausible multi-stage attack chain on one host.
type Path struct {
	Host  string  `json:"host"`
	Score float64 `json:"score"`
	Steps []Step  `json:"steps"`
}

// AttackMap is the graph of the attack surface plus derived attack paths.
type AttackMap struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
	Paths []Path `json:"paths"`
}

// BuildAttackMap builds host → endpoint → parameter → threat-class graph and
// the attack paths. A path takes, per attack-chain stage, the highest-risk
// finding on a host and orders the stages; hosts reaching fewer than two
// stages have no chain and yield no path.
func BuildAttackMap(findings core.Findings) AttackMap {
	nodes := map[string]*Node{}
	var edges []Edge
	edgeSeen := map[string]bool{}

	touch := func(id, kind, label string, f *core.Finding, cls Class, score float64) {
		n := nodes[id]
		if n == nil {
			n = &Node{ID: id, Kind: kind, Label: label, Severity: f.Severity}
			if kind == KindThreat {
				n.Stage = cls.Stage
			}
			nodes[id] = n
		}
		n.Count++
		n.Severity = worse(n.Severity, f.Severity)
		if score > n.Risk {
			n.Risk = score
		}
	}
	link := func(from, to string) {
		k := from + "\x00" + to
		if !edgeSeen[k] {
			edgeSeen[k] = true
			edges = append(edges, Edge{from, to})
		}
	}

	type pick struct {
		step  Step
		score float64
	}
	chains := map[string]map[Stage]pick{}

	for _, f := range findings {
		if f == nil {
			continue
		}
		cls := Classify(f.Type, f.CWE)
		score := riskScore(f)
		host, path := hostOf(f.URL), pathOf(f.URL)
		hostID := "h:" + host
		epID := hostID + "|" + path
		leaf := epID
		touch(hostID, KindHost, host, f, cls, score)
		touch(epID, KindEndpoint, path, f, cls, score)
		link(hostID, epID)
		if f.Parameter != "" {
			paramID := epID + "|" + f.Parameter
			touch(paramID, KindParam, f.Parameter, f, cls, score)
			link(epID, paramID)
			leaf = paramID
		}
		threatID := leaf + "|" + cls.Name
		touch(threatID, KindThreat, cls.Name, f, cls, score)
		link(leaf, threatID)

		if chains[host] == nil {
			chains[host] = map[Stage]pick{}
		}
		if cur, ok := chains[host][cls.Stage]; !ok || score > cur.score {
			title := f.Title
			if title == "" {
				title = f.Type
			}
			chains[host][cls.Stage] = pick{Step{
				Stage: cls.Stage, Class: cls.Name, Technique: cls.Technique,
				Severity: f.Severity, URL: f.URL, Parameter: f.Parameter, Title: title,
			}, score}
		}
	}

	m := AttackMap{Nodes: []Node{}, Edges: []Edge{}, Paths: []Path{}}
	for _, n := range nodes {
		m.Nodes = append(m.Nodes, *n)
	}
	sort.Slice(m.Nodes, func(i, j int) bool { return m.Nodes[i].ID < m.Nodes[j].ID })
	if edges != nil {
		m.Edges = edges
	}

	for host, byStage := range chains {
		if len(byStage) < 2 {
			continue
		}
		p := Path{Host: host}
		var scores []float64
		for st := range byStage {
			p.Steps = append(p.Steps, byStage[st].step)
			scores = append(scores, byStage[st].score)
		}
		sort.Slice(p.Steps, func(i, j int) bool { return stageOrder[p.Steps[i].Stage] < stageOrder[p.Steps[j].Stage] })
		p.Score = aggregateRisk(scores)
		m.Paths = append(m.Paths, p)
	}
	sort.Slice(m.Paths, func(i, j int) bool {
		if m.Paths[i].Score != m.Paths[j].Score {
			return m.Paths[i].Score > m.Paths[j].Score
		}
		return m.Paths[i].Host < m.Paths[j].Host
	})
	return m
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func firstN(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
