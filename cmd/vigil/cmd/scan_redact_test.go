package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/reporting"
	"github.com/TyrusRC/vigil/internal/scanner"
)

// A login in the target URL must not reach any part of the report, however
// short the password is.
func TestReportHasNoLoginFromTheTargetURL(t *testing.T) {
	for _, login := range []string{"alice:pw1", "alice:long-pass%21word", "tokentokentoken"} {
		target := "https://" + login + "@a.test/item?id=1"
		f := core.NewFinding("SQL Injection", core.SeverityHigh).At(target, "id")
		f.Evidence = "requested " + target
		f.Reproduce = "curl '" + target + "'"
		f.Metadata = map[string]any{"affected_urls": []string{target}}
		result := &scanner.ScanResult{
			Targets: []string{target}, Findings: core.Findings{f}, Errors: []string{target + ": cut short"},
			TargetStatus: []scanner.TargetStatus{{
				URL: target, Errors: []string{"GET " + target}, UntestedParameters: []string{target + " (query)"},
			}},
		}
		redactResult(result, newRedactor([]string{target}, nil, nil, nil))

		var out bytes.Buffer
		if err := reporting.NewReport(result).WriteJSON(&out); err != nil {
			t.Fatal(err)
		}
		password := login[strings.Index(login, ":")+1:]
		if strings.Contains(out.String(), password) || strings.Contains(out.String(), "alice") {
			t.Errorf("%s survived in %s", login, out.String())
		}
		if !strings.Contains(out.String(), `"url": "https://a.test/item?id=1"`) {
			t.Errorf("the target URL itself must stay readable: %s", out.String())
		}
		if got := storedTargets([]string{target}); got[0] != "https://a.test/item?id=1" {
			t.Errorf("stored target = %q", got[0])
		}
	}
}
