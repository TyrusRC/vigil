package cmd

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/TyrusRC/vigil/internal/core"
	httpx "github.com/TyrusRC/vigil/internal/http"
	"github.com/TyrusRC/vigil/internal/verification"
)

// runVerification re-exercises findings to confirm them, reusing the scan's
// transport settings (headers, cookies, proxy, TLS posture) so verification
// requests carry the same session as the scan that produced the findings. It
// reports a one-line summary to stderr and mutates confirmed findings in place.
// verifyTimeout bounds the whole verification pass, independent of the scan.
const verifyTimeout = 3 * time.Minute

// verifyShare is the largest fraction of --timeout that verification may take.
const verifyShare = 5 // one fifth

// splitTimeout divides the total run time between scanning and verification.
// Verification gets up to verifyTimeout but never more than a fifth of the
// total, so short runs still spend most of their time scanning.
func splitTimeout(total time.Duration, verify bool) (scan, verification time.Duration) {
	if !verify {
		return total, 0
	}
	verification = min(verifyTimeout, total/verifyShare)
	return total - verification, verification
}

func runVerification(ctx context.Context, findings core.Findings, headerMap map[string]string, sessionCookies string) {
	client := httpx.NewClient().
		WithHeaders(headerMap).
		WithCookies(sessionCookies).
		WithUserAgent(userAgent).
		WithProxy(proxy).
		WithInsecure(insecure)

	engine := verification.NewEngine(client)
	rounds := 3 // multi-round proof-based scanning
	sum := engine.VerifyMultiRound(ctx, findings, rounds)
	if sum.Attempted > 0 {
		fmt.Fprintf(os.Stderr, "[*] Verification (%d rounds): confirmed %d/%d findings\n",
			rounds, sum.Confirmed, sum.Attempted)
	}
}
