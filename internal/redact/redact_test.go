package redact

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/core"
)

func TestFindings_NoSecretSurvives(t *testing.T) {
	const (
		session = "s3cr3t/session+value"
		token   = "tok-abcdefghijkl"
		issued  = "server-issued-session-42"
		jwtSig  = "c2lnbmF0dXJlLXNpZ25hdHVyZQ"
	)
	f := core.NewFinding("SQL Injection", core.SeverityHigh).At("https://a.test/?next=s3cr3t%2Fsession%2Bvalue", "id")
	f.Request = "GET /?id=1' HTTP/1.1\r\nHost: a.test\r\nCookie: session=" + session + "; lang=en\r\nAuthorization: Bearer " + token + "\r\nX-Api-Key: other-key\r\n\r\n"
	f.Response = "HTTP/1.1 200 OK\nSet-Cookie: sid=" + issued + "; Path=/; HttpOnly\nWWW-Authenticate: Basic realm=\"x\"\n\nyour token is " + token
	f.Reproduce = "curl -sk -i -H 'Cookie: session=" + session + "' -H 'X-Trace: 1' 'https://a.test/'"
	f.Evidence = "the page shows " + issued + " and eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0." + jwtSig
	f.Metadata = map[string]any{
		"note": []string{"cookie " + session},
		core.ParamContextKey: core.ParamContext{
			Param:    core.Parameter{Name: "sid", Location: core.ParamLocationCookie, Value: issued},
			Siblings: []core.Parameter{{Name: "csrf_token", Location: core.ParamLocationBody, Value: "abc"}, {Name: "q", Value: "shoes"}},
		},
	}
	New([]string{"session=" + session + "; theme=dark"}, "Bearer "+token).Findings(core.Findings{f, nil})

	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	for _, s := range []string{session, "s3cr3t%2Fsession", token, issued, "other-key", jwtSig, `"abc"`} {
		if strings.Contains(out, s) {
			t.Errorf("%q survived in %s", s, out)
		}
	}
	for _, want := range []string{
		"id=1'", "Host: a.test", "Cookie: session=[redacted]; lang=[redacted]", "Authorization: Bearer [redacted]",
		"Set-Cookie: sid=[redacted]; Path=/; HttpOnly", "Basic realm=", "'X-Trace: 1'", "eyJzdWIiOiJhIn0",
	} {
		if !strings.Contains(f.Request+f.Response+f.Reproduce+f.Evidence+out, want) {
			t.Errorf("%q should have been kept", want)
		}
	}
}

// The replay context never reaches a report, but it does reach the database and
// other consumers of the finding.
func TestFindings_MasksReplayContext(t *testing.T) {
	f := core.NewFinding("SQL Injection", core.SeverityHigh).At("https://a.test/", "id")
	f.Metadata = map[string]any{core.ParamContextKey: core.ParamContext{
		Param:    core.Parameter{Name: "sid", Location: core.ParamLocationCookie, Value: "short"},
		Siblings: []core.Parameter{{Name: "csrf_token", Location: core.ParamLocationBody, Value: "abc"}, {Name: "q", Value: "shoes"}},
	}}
	New(nil).Findings(core.Findings{f})
	pc := f.Metadata[core.ParamContextKey].(core.ParamContext)
	if pc.Param.Value != Mask || pc.Siblings[0].Value != Mask || pc.Siblings[1].Value != "shoes" {
		t.Errorf("context = %+v", pc)
	}
}

func TestFindings_KeepsThePayload(t *testing.T) {
	f := core.NewFinding("SQL Injection", core.SeverityHigh).At("https://a.test/", "track")
	f.Request = "GET / HTTP/1.1\nCookie: track=' OR 1=1--; sid=aaaaaaaaaaaaaaaaaaaa\n\n"
	New(nil).Findings(core.Findings{f})
	if !strings.Contains(f.Request, "track=' OR 1=1--") || strings.Contains(f.Request, "aaaa") {
		t.Errorf("request = %q", f.Request)
	}
}

// A finding about a cookie has the cookie's name as its parameter.
func TestFindings_ServerIssuedCookieIsNeverThePayload(t *testing.T) {
	f := core.NewFinding("Cookie/Session Misconfiguration", core.SeverityLow).At("https://a.test/", "sid")
	f.Response = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=server-issued-session-42; Path=/\r\n\r\n"
	f.Evidence = "sid=server-issued-session-42 has no Secure flag"
	New(nil).Findings(core.Findings{f})
	if strings.Contains(f.Response+f.Evidence, "server-issued") {
		t.Errorf("cookie value survived: %q, %q", f.Response, f.Evidence)
	}
}

func TestNew_IgnoresShortValues(t *testing.T) {
	if got := New([]string{"lang=en"}, "1", "").Text("one, 1, en, open"); got != "one, 1, en, open" {
		t.Errorf("ordinary text changed: %q", got)
	}
}
