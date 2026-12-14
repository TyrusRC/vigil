package scoring

import (
	"strings"

	"github.com/TyrusRC/vigil/internal/core"
)

// Enrich fills the CVSS score and vector for findings that lack one. Findings
// that already carry a non-zero CVSS (e.g. NVD via jsdep, or nuclei) are left
// untouched - authoritative external scores win. Mutates findings in place.
func Enrich(findings core.Findings) { EnrichFor(findings, false) }

// EnrichFor is Enrich with scan context. When the scan was authenticated, a
// weakness found on the logged-in surface (Finding.AuthRequired, or unknown)
// needs at least a low-privilege account, so a CWE-based vector that says PR:N is rescored with PR:L. The
// severity-only fallback vectors are left alone: they are not about reach.
func EnrichFor(findings core.Findings, authenticated bool) {
	for _, f := range findings {
		if f == nil || f.CVSS > 0 {
			continue
		}
		vector, fromCWE := defaultVector(f.CWE, f.Severity)
		if vector == "" {
			continue
		}
		// A finding whose URL was checked and answers anonymous visitors keeps
		// PR:N even in an authenticated scan; an unchecked one gets PR:L.
		needsAccount := authenticated && (f.AuthRequired == nil || *f.AuthRequired)
		if needsAccount && fromCWE {
			vector = strings.Replace(vector, "/PR:N/", "/PR:L/", 1)
		}
		score, err := Score(vector)
		if err != nil {
			continue
		}
		f.CVSSVector = vector
		f.CVSS = score
	}
}
