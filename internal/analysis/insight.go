package analysis

import (
	"strings"

	"github.com/TyrusRC/vigil/internal/core"
)

// Priority is the action bucket a finding falls into, derived from its risk.
const (
	PriorityFixNow  = "fix-now"
	PrioritySoon    = "soon"
	PriorityBacklog = "backlog"
	PriorityInfo    = "info"
)

// Risk thresholds (0–100) separating the priority buckets.
const (
	fixNowRisk  = 70
	soonRisk    = 40
	backlogRisk = 15
)

// impacts is the plain-language consequence of each class.
var impacts = map[string]string{
	"Injection (data store)":            "An attacker can read or change data in the database, and may take over the application.",
	"Code / command execution":          "An attacker can run their own code or commands on the server.",
	"XML external entity":               "An attacker can read server files or make the server call internal systems through XML input.",
	"Server-side request forgery":       "An attacker can make the server send requests to internal services or cloud metadata.",
	"File access / inclusion":           "An attacker can read, or include and run, files they should not reach.",
	"Client-side injection":             "An attacker can run script in a victim's browser to steal sessions or act as the user.",
	"Broken access control":             "Users can reach other users' data or higher-privileged functions.",
	"Authentication / session weakness": "Accounts or sessions can be impersonated, hijacked or forced.",
	"Exposed secrets":                   "A leaked key or credential can be reused to access systems directly.",
	"Protocol / cache abuse":            "Shared caches, proxies or redirects can be abused to serve or steal content from other users.",
	"Availability / abuse":              "The service can be slowed, exhausted or manipulated by abusive requests.",
	"Unrestricted file upload":          "An attacker can upload a malicious file and possibly execute it.",
	"Information exposure":              "Internal details are revealed that help an attacker plan further attacks.",
	"Security misconfiguration":         "A missing or weak protection lowers the cost of other attacks.",
	"Other weakness":                    "See the finding details for the specific risk.",
}

// Insight is a finding translated into a consistent, triage-ready description.
// It is derived only from the finding, so it is stable and reproducible.
type Insight struct {
	Class     string   `json:"class"`
	Stride    []string `json:"stride"`
	Stage     Stage    `json:"stage"`
	Technique string   `json:"technique"`
	Risk      float64  `json:"risk"`
	Priority  string   `json:"priority"`
	Headline  string   `json:"headline"`
	Location  string   `json:"location"`
	Impact    string   `json:"impact"`
	Fix       string   `json:"fix"`
	Engines   []string `json:"engines"`
}

// priorityFor buckets a 0–100 risk score. A critical or high severity finding is
// never below "soon", even at low confidence: it may well be real, and the cost
// of missing it is much larger than the cost of verifying it.
func priorityFor(risk float64, severity core.Severity) string {
	if severity == core.SeverityCritical || severity == core.SeverityHigh {
		if p := priorityFor(risk, ""); p == PriorityBacklog || p == PriorityInfo {
			return PrioritySoon
		}
	}
	switch {
	case risk >= fixNowRisk:
		return PriorityFixNow
	case risk >= soonRisk:
		return PrioritySoon
	case risk >= backlogRisk:
		return PriorityBacklog
	default:
		return PriorityInfo
	}
}

// headline returns a readable title: the finding's Title/Type, with machine
// identifiers like "exposed-env-file" turned into "Exposed env file".
func headline(f *core.Finding) string {
	h := strings.TrimSpace(f.Title)
	if h == "" {
		h = strings.TrimSpace(f.Type)
	}
	if h == "" {
		return "Untitled finding"
	}
	if !strings.ContainsAny(h, " ()") && strings.ContainsAny(h, "-_") {
		h = strings.ReplaceAll(strings.ReplaceAll(h, "-", " "), "_", " ")
		h = strings.ToUpper(h[:1]) + h[1:]
	}
	return h
}

// engineName turns an internal tool label into something an operator reads.
func engineName(tool string) string {
	switch {
	case tool == "":
		return "native"
	case strings.HasPrefix(tool, "template-scanner:"):
		return "template " + strings.TrimPrefix(tool, "template-scanner:")
	default:
		return tool
	}
}

func engines(f *core.Finding) []string {
	var out []string
	if by, ok := f.Metadata["detected_by"]; ok {
		switch v := by.(type) {
		case []string:
			for _, n := range v {
				out = append(out, engineName(n))
			}
		case []interface{}: // after a JSON round-trip through the database
			for _, n := range v {
				if s, ok := n.(string); ok {
					out = append(out, engineName(s))
				}
			}
		}
	}
	if len(out) == 0 {
		out = []string{engineName(f.Tool)}
	}
	return out
}

func location(f *core.Finding) string {
	loc := pathOf(f.URL)
	if f.Parameter != "" {
		kind := "parameter"
		if strings.Contains(strings.ToLower(f.Type), "header") {
			kind = "header"
		}
		loc = kind + " “" + f.Parameter + "” on " + loc
	}
	if n, ok := f.Metadata["affected_count"]; ok {
		switch c := n.(type) {
		case int:
			if c > 1 {
				loc += " (+" + itoa(c-1) + " more URLs)"
			}
		case float64: // JSON number
			if c > 1 {
				loc += " (+" + itoa(int(c)-1) + " more URLs)"
			}
		}
	}
	return loc
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// Describe computes the Insight for one finding.
func Describe(f *core.Finding) Insight {
	cls := Classify(f.Type, f.CWE)
	risk := riskScore(f)
	fix := strings.TrimSpace(f.Remediation)
	if fix == "" {
		fix = cls.Mitigate
	}
	impact := impacts[cls.Name]
	if impact == "" {
		impact = impacts[fallbackClass.Name]
	}
	return Insight{
		Class: cls.Name, Stride: cls.Stride, Stage: cls.Stage, Technique: cls.Technique,
		Risk: risk, Priority: priorityFor(risk, f.Severity), Headline: headline(f), Location: location(f),
		Impact: impact, Fix: fix, Engines: engines(f),
	}
}
