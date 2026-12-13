package scanner

import (
	"context"
	"fmt"
	"os"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/detection/sensitiveurl"
)

// testSensitiveURL flags credentials, tokens and personal data in the target
// URL and in the links on its page (WEB-DATA-002, CWE-598).
func (s *InternalScanner) testSensitiveURL(ctx context.Context, targetURL string) []*core.Finding {
	if s.config.Verbose {
		fmt.Fprintf(os.Stderr, "[*] Checking for sensitive data in URLs on '%s'...\n", targetURL)
	}
	findings, err := sensitiveurl.New(s.client).Detect(ctx, targetURL)
	if err != nil {
		return nil
	}
	return findings
}
