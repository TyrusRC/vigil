package zap

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/TyrusRC/vigil/internal/core"
)

// Tool is the Tool of every finding that comes from ZAP.
const Tool = "zap"

const maxEvidenceBody = 16 << 10

// alert is an entry of alert/view/alerts.
type alert struct {
	PluginID    string            `json:"pluginId"`
	AlertRef    string            `json:"alertRef"`
	Name        string            `json:"alert"`
	Risk        string            `json:"risk"`
	Confidence  string            `json:"confidence"`
	URL         string            `json:"url"`
	Param       string            `json:"param"`
	Attack      string            `json:"attack"`
	Evidence    string            `json:"evidence"`
	Other       string            `json:"other"`
	Description string            `json:"description"`
	Solution    string            `json:"solution"`
	Reference   string            `json:"reference"`
	CWE         string            `json:"cweid"`
	InputVector string            `json:"inputVector"`
	MessageID   string            `json:"messageId"`
	Tags        map[string]string `json:"tags"`
}

// message is the answer of core/view/message.
type message struct {
	RequestHeader  string `json:"requestHeader"`
	RequestBody    string `json:"requestBody"`
	ResponseHeader string `json:"responseHeader"`
	ResponseBody   string `json:"responseBody"`
}

var severities = map[string]core.Severity{
	"High": core.SeverityHigh, "Medium": core.SeverityMedium, "Low": core.SeverityLow, "Informational": core.SeverityInfo,
}

var confidences = map[string]core.Confidence{
	"Low": core.ConfidenceLow, "Medium": core.ConfidenceMedium, "High": core.ConfidenceHigh, "Confirmed": core.ConfidenceConfirmed,
}

var (
	owaspTag = regexp.MustCompile(`^OWASP_(\d{4})_A(\d{2})$`)
	wstgTag  = regexp.MustCompile(`^WSTG-[vV]\d+-([A-Z]+-\d+)$`)
)

// finding converts a, or returns nil for an alert that is not one: a false
// positive marker or something of unknown risk.
func (a *alert) finding() *core.Finding {
	severity, ok := severities[a.Risk]
	confidence, known := confidences[a.Confidence]
	if !ok || !known {
		return nil
	}
	id, mapped := identities[a.AlertRef]
	if !mapped {
		id, mapped = identities[a.PluginID]
	}
	if !mapped {
		id.kind = a.Name
	}
	param := a.Param
	if id.param != "" {
		param = id.param
	}
	f := core.NewFinding(id.kind, severity).At(a.location(), param).ByTool(Tool)
	if id.detail {
		f.Title = a.Name
		if u, err := url.Parse(a.URL); err == nil && id.kind == exposedFile {
			f.Title += ": " + u.Path
		}
	}
	f.Confidence = confidence
	f.Description = a.Description
	f.Remediation = a.Solution
	for _, ref := range strings.Fields(a.Reference) {
		if strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "http://") {
			f.References = append(f.References, ref)
		}
	}
	if a.CWE != "" && a.CWE != "0" && a.CWE != "-1" {
		f.CWE = []string{"CWE-" + a.CWE}
	}
	for tag := range a.Tags {
		if m := owaspTag.FindStringSubmatch(tag); m != nil {
			f.Top10 = append(f.Top10, "A"+m[2]+":"+m[1])
		} else if m := wstgTag.FindStringSubmatch(tag); m != nil {
			f.WSTG = append(f.WSTG, "WSTG-"+m[1])
		}
	}
	slices.Sort(f.Top10)
	slices.Sort(f.WSTG)

	var evidence []string
	add := func(label, value string) {
		if value = strings.TrimSpace(value); value != "" {
			evidence = append(evidence, label+": "+value)
		}
	}
	add("Alert", a.Name)
	add("Parameter", a.Param)
	add("Attack", a.Attack)
	add("Evidence", a.Evidence)
	add("Details", a.Other)
	f.Evidence = strings.Join(evidence, "\n")

	f.Metadata["zap.rule"] = a.PluginID
	f.Metadata["zap.alert_ref"] = a.AlertRef
	if a.InputVector != "" {
		f.Metadata["zap.input_vector"] = a.InputVector
	}
	return f
}

// location is the alert's URL without the attack in it, so that the same bug has
// the same URL in every run.
func (a *alert) location() string {
	u, err := url.Parse(a.URL)
	if err != nil || a.Attack == "" || a.Param == "" {
		return a.URL
	}
	pairs := strings.Split(u.RawQuery, "&")
	for i, pair := range pairs {
		raw, _, _ := strings.Cut(pair, "=")
		if name, err := url.QueryUnescape(raw); err == nil && name == a.Param {
			pairs[i] = raw + "="
		}
	}
	u.RawQuery = strings.Join(pairs, "&")
	return u.String()
}

// attach adds the recorded exchange to f.
func (m *message) attach(f *core.Finding) {
	// ZAP writes "GET http://host/path HTTP/1.1", as it was sent to the proxy.
	head := m.RequestHeader
	line, rest, _ := strings.Cut(head, "\r\n")
	if parts := strings.SplitN(line, " ", 3); len(parts) == 3 {
		if u, err := url.Parse(parts[1]); err == nil && u.Host != "" {
			head = fmt.Sprintf("%s %s %s\r\n%s", parts[0], u.RequestURI(), parts[2], rest)
		}
	}
	f.WithExchange(head+clip(m.RequestBody), m.ResponseHeader+clip(m.ResponseBody))
}

func clip(body string) string {
	if len(body) <= maxEvidenceBody {
		return body
	}
	return fmt.Sprintf("%s\r\n\r\n[... %d more bytes truncated ...]", strings.ToValidUTF8(body[:maxEvidenceBody], ""), len(body)-maxEvidenceBody)
}

// Consolidate merges the findings of a scan. ZAP's findings that vigil's other
// engines have too are folded into theirs, which keep their identity across
// runs with and without ZAP.
func Consolidate(all core.Findings) core.Findings {
	var own, zaps core.Findings
	for _, f := range all {
		if f.Tool == Tool {
			zaps = append(zaps, f)
		} else {
			own = append(own, f)
		}
	}
	own = own.Consolidate()
	var extra core.Findings
	for _, z := range zaps.Consolidate() {
		i := slices.IndexFunc(own, func(f *core.Finding) bool { return sameBug(f, z) })
		if i < 0 {
			extra = append(extra, z)
			continue
		}
		absorb(own[i], z)
	}
	return append(own, extra...)
}

func absorb(f, z *core.Finding) {
	if f.Request == "" && f.Response == "" {
		f.Request, f.Response = z.Request, z.Response
	}
	if len(f.CWE) == 0 {
		f.CWE = z.CWE
	}
	if len(f.References) == 0 {
		f.References = z.References
	}
	if f.Metadata == nil {
		f.Metadata = map[string]any{}
	}
	engines, _ := f.Metadata["detected_by"].([]string)
	if len(engines) == 0 {
		name := f.Tool
		if name == "" {
			name = "native"
		}
		engines = []string{name}
	}
	if !slices.Contains(engines, Tool) {
		engines = append(slices.Clone(engines), Tool)
	}
	f.Metadata["detected_by"] = engines
}

// siteWide are classes whose parameter names a header or cookie, which is the
// same on every page.
var siteWide = []string{"missing-security-header", "information-disclosure-header", "cookie-session-misconfiguration"}

// sameBug reports whether z, from ZAP, is the bug f describes: the same place
// and input, and the same class or weakness.
func sameBug(f, z *core.Finding) bool {
	if !strings.EqualFold(f.Parameter, z.Parameter) {
		return false
	}
	fu, err1 := url.Parse(f.URL)
	zu, err2 := url.Parse(z.URL)
	if err1 != nil || err2 != nil || fu.Scheme != zu.Scheme || !strings.EqualFold(fu.Hostname(), zu.Hostname()) || portOf(fu) != portOf(zu) {
		return false
	}
	class := classOf(z)
	sameClass := classOf(f) == class
	if sameClass && slices.Contains(siteWide, class) {
		return true
	}
	if strings.TrimRight(fu.Path, "/") != strings.TrimRight(zu.Path, "/") {
		return false
	}
	if z.Parameter == "" {
		return sameClass
	}
	return sameClass || slices.ContainsFunc(z.CWE, func(c string) bool { return slices.Contains(f.CWE, c) })
}

// classOf is the class f gets in the report.
func classOf(f *core.Finding) string {
	c := core.Finding{Class: f.Class, Type: f.Type}
	c.AssignIdentity()
	return c.Class
}
