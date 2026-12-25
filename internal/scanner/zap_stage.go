package scanner

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/http"
	"github.com/TyrusRC/vigil/internal/scope"
	"github.com/TyrusRC/vigil/internal/zap"
)

// zapClient returns the HTTP client OWASP ZAP's traffic goes out with: the
// scan's identity, scope, proxy and rate limit. It must be called before the
// internal scanner starts, which changes its client.
func zapClient(internal *InternalScanner, config *Config) (*http.Client, *scope.Scope) {
	client := http.NewClient()
	var sc *scope.Scope
	if internal != nil && internal.client != nil {
		client = internal.client.Clone()
		sc = internal.config.Scope
	}
	applyScanConfigInPlace(client, config)
	return client, sc
}

// runZAP scans the targets with OWASP ZAP and records what it did not test. It
// reports whether ZAP ran.
func runZAP(ctx context.Context, settings zap.Settings, client *http.Client, sc *scope.Scope, targets []*core.Target, status *runStatus, emit func(*core.Finding), onError func(string)) bool {
	job := zap.Job{Settings: settings, Scope: sc, Client: client}
	for _, t := range targets {
		job.Targets = append(job.Targets, t.URL())
	}
	problem := func(reason, message string) {
		onError(message)
		for _, t := range targets {
			status.problem(t.URL(), reason, message)
		}
	}

	result, err := zap.Run(ctx, job)
	if result != nil {
		for _, f := range result.Findings {
			emit(f)
		}
	}
	switch {
	case ctx.Err() != nil:
		problem(stopReasonOf(ctx), "zap: stopped, the scan ended first")
		return true
	case errors.Is(err, zap.ErrMissing):
		fmt.Fprintf(os.Stderr, "\n[!] OWASP ZAP CHECKS DID NOT RUN: %v\n[!] This scan is incomplete. Install ZAP, or pass --no-zap to scan without it on purpose.\n\n", err)
		problem(StopToolMissing, fmt.Sprintf("zap: checks not run: %v", err))
		return false
	case err != nil:
		fmt.Fprintf(os.Stderr, "[!] OWASP ZAP failed: %v\n", err)
		problem(StopError, fmt.Sprintf("zap: %v", err))
		return true
	}
	if result.TimedOut {
		problem(StopTimeLimit, "zap: stopped at its time limit before it was done")
	}
	if result.Unreachable {
		problem(StopTargetUnreachable, "zap: no target answered")
	}
	for _, p := range result.Problems {
		problem(StopError, "zap: "+p)
	}
	return true
}
