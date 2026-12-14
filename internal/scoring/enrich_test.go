package scoring

import (
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/core"
)

func TestEnrich_FillsZeroCVSS(t *testing.T) {
	f := core.NewFinding("SQL Injection", core.SeverityCritical)
	f.CWE = []string{"CWE-89"}
	Enrich(core.Findings{f})
	if f.CVSS < 9.0 {
		t.Errorf("CVSS = %v, want >= 9.0", f.CVSS)
	}
	if f.CVSSVector == "" {
		t.Error("CVSSVector should be set after Enrich")
	}
}

func TestEnrich_PreservesExternalScore(t *testing.T) {
	f := core.NewFinding("Vulnerable Dependency", core.SeverityHigh)
	f.CVSS = 7.3 // externally provided (e.g. NVD)
	Enrich(core.Findings{f})
	if f.CVSS != 7.3 {
		t.Errorf("external CVSS overwritten: got %v, want 7.3", f.CVSS)
	}
	if f.CVSSVector != "" {
		t.Errorf("should not synthesize a vector for an external score, got %q", f.CVSSVector)
	}
}

func TestEnrich_InfoNoMappingStaysZero(t *testing.T) {
	f := core.NewFinding("Informational", core.SeverityInfo)
	Enrich(core.Findings{f})
	if f.CVSS != 0.0 {
		t.Errorf("Info CVSS = %v, want 0.0", f.CVSS)
	}
}

func TestEnrichFor_AuthenticatedScanNeedsPrivileges(t *testing.T) {
	anon := core.NewFinding("SQL Injection", core.SeverityCritical)
	anon.CWE = []string{"CWE-89"}
	authed := core.NewFinding("SQL Injection", core.SeverityCritical)
	authed.CWE = []string{"CWE-89"}
	EnrichFor(core.Findings{anon}, false)
	EnrichFor(core.Findings{authed}, true)
	if !strings.Contains(authed.CVSSVector, "/PR:L/") || strings.Contains(anon.CVSSVector, "/PR:L/") {
		t.Errorf("vectors: anon=%s authed=%s", anon.CVSSVector, authed.CVSSVector)
	}
	if authed.CVSS >= anon.CVSS {
		t.Errorf("needing a login must lower the score: anon=%v authed=%v", anon.CVSS, authed.CVSS)
	}
}

func TestEnrichFor_SeverityFallbackIgnoresAuth(t *testing.T) {
	f := core.NewFinding("Missing Security Header", core.SeverityMedium)
	f.CWE = []string{"CWE-99999"}
	EnrichFor(core.Findings{f}, true)
	if strings.Contains(f.CVSSVector, "/PR:L/") {
		t.Errorf("severity fallback must not change with authentication: %s", f.CVSSVector)
	}
}

func TestEnrichForUsesPerFindingAccess(t *testing.T) {
	yes, no := true, false
	mk := func(auth *bool) *core.Finding {
		return &core.Finding{CWE: []string{"CWE-89"}, Severity: core.SeverityCritical, AuthRequired: auth}
	}
	needs, public, unknown := mk(&yes), mk(&no), mk(nil)
	EnrichFor(core.Findings{needs, public, unknown}, true)
	if !strings.Contains(needs.CVSSVector, "/PR:L/") || !strings.Contains(unknown.CVSSVector, "/PR:L/") {
		t.Errorf("login-gated and unchecked findings must be PR:L: %s %s", needs.CVSSVector, unknown.CVSSVector)
	}
	if !strings.Contains(public.CVSSVector, "/PR:N/") {
		t.Errorf("a publicly reachable finding must stay PR:N: %s", public.CVSSVector)
	}
}
