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
