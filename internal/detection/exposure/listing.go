package exposure

import (
	"context"
	"regexp"

	"github.com/TyrusRC/vigil/internal/core"
)

// directoryIndex matches the titles of the auto-generated listings of Apache
// and nginx ("Index of /") and Python's http.server ("Directory listing for /").
var directoryIndex = regexp.MustCompile(`(?i)<title>\s*(Index of|Directory listing for) /`)

// directoryListing reports the target's directory when the server lists it.
func (d *Detector) directoryListing(ctx context.Context, dirURL string) *core.Finding {
	resp, err := d.client.Get(ctx, dirURL)
	if err != nil || resp.StatusCode != 200 {
		return nil
	}
	title := directoryIndex.FindString(resp.Body)
	if title == "" {
		return nil
	}
	finding := core.NewFinding("Directory Listing Enabled", core.SeverityLow)
	finding.URL = dirURL
	finding.Tool = "exposure-detector"
	finding.Confidence = core.ConfidenceConfirmed
	finding.Description = "The web server lists the files of this directory, including ones no page links to."
	finding.Evidence = "Response title: " + title
	finding.Remediation = "Turn off automatic directory indexes (Apache: Options -Indexes; nginx: autoindex off)."
	finding.WithOWASPMapping([]string{"WSTG-CONF-04"}, []string{"A02:2025"}, []string{"CWE-548"})
	return finding
}
