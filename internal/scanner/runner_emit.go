package scanner

import (
	"context"
	"fmt"
	"os"
	"sync"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/decision"
	"github.com/TyrusRC/vigil/internal/http"
)

// emit forwards findings from a detector goroutine to the shared channel.
// The collector goroutine in InternalScanner.Scan is GUARANTEED to be
// draining findingsChan until close() runs — close happens after all
// wg.Wait() calls return, so no producer can outlive the collector. A
// ctx-guarded send was tried and reverted: it dropped already-collected
// findings on timeout, which is strictly worse than letting the buffered
// channel absorb the trailing batch.
func emit(_ context.Context, ch chan<- *core.Finding, findings []*core.Finding) {
	for _, f := range findings {
		ch <- f
	}
}

// launch schedules fn to run in its own goroutine under wg. Used by the
// URL-level runner to keep each detector dispatch a single line. A panic
// in any single detector is caught so it doesn't crash the entire scan.
func (s *InternalScanner) launch(wg *sync.WaitGroup, fn func()) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				fmt.Fprintf(os.Stderr, "[!] detector panic: %v\n", r)
				s.shortfall.add(StopError, "a detector crashed: %v", r)
			}
		}()
		fn()
	}()
}

// rawProbeSkipped records that a raw-socket check did not run because of the proxy.
func (s *InternalScanner) rawProbeSkipped() {
	s.shortfall.add(StopError, "raw-socket checks (TLS, smuggling and similar) not run: they cannot go through the proxy")
}

// runTemplateTests executes nuclei-compatible templates against a target.
// proxyURL, when non-empty, routes all template traffic through the given proxy.
// scanCfg, when non-nil, also forwards Headers/Cookies/UserAgent so template
// requests inherit the same authentication and Burp-Suite plumbing as native
// detectors.
func (s *InternalScanner) runTemplateTests(ctx context.Context, wg *sync.WaitGroup, findingsChan chan<- *core.Finding, target *core.Target, proxyURL string, scanCfg *Config) {
	wg.Add(1)
	go func() {
		defer wg.Done()

		if s.config.Verbose {
			fmt.Fprintf(os.Stderr, "[*] Running template scanner...\n")
		}

		tsCfg := DefaultTemplateScanConfig()
		tsCfg.Verbose = s.config.Verbose
		tsCfg.ProxyURL = proxyURL
		tsCfg.Client = s.client
		tsCfg.NoWhois = s.config.Safe
		tsCfg.ExcludeTags = s.config.ExcludeTemplateTags
		if scanCfg != nil {
			tsCfg.Headers = scanCfg.Headers
			tsCfg.Cookies = scanCfg.Cookies
			tsCfg.UserAgent = scanCfg.UserAgent
			tsCfg.Insecure = scanCfg.Insecure
		}

		if len(s.config.TemplatePaths) == 1 {
			tsCfg.TemplatesDir = s.config.TemplatePaths[0]
		} else {
			tsCfg.TemplatesDir = s.config.TemplatePaths[0]
			tsCfg.TemplatePaths = s.config.TemplatePaths[1:]
		}

		if len(s.config.TemplateTags) > 0 {
			tsCfg.IncludeTags = s.config.TemplateTags
		}

		// Template-relevance decision engine (Jev / deterministic). Env-driven
		// (VIGIL_DECIDE / AI_GATEWAY_API_KEY / VIGIL_DECIDE_TOP); feeds the
		// detected tech so the engine ranks templates for THIS target.
		tsCfg.Decision = decision.FromEnv()
		if tsCfg.Decision.Enabled && s.techHint != nil {
			tsCfg.TechTokens = s.techHint.Technologies
		}

		ts, err := NewTemplateScanner(tsCfg)
		if err != nil {
			s.shortfall.add(StopError, "templates: %v", err)
			if s.config.Verbose {
				fmt.Fprintf(os.Stderr, "[!] Template scanner creation failed: %v\n", err)
			}
			return
		}

		tsResult, err := ts.ScanWithLoad(http.WithRawGuard(ctx, s.client, target.BaseURL(), s.rawProbeSkipped), target)
		if err != nil {
			s.shortfall.add(StopError, "templates: %v", err)
			if s.config.Verbose {
				fmt.Fprintf(os.Stderr, "[!] Template scan error: %v\n", err)
			}
			return
		}

		emit(ctx, findingsChan, tsResult.Findings)

		if s.config.Verbose {
			fmt.Fprintf(os.Stderr, "[+] Template scanner completed: %d findings from %d/%d templates\n",
				len(tsResult.Findings), tsResult.TemplatesRun, tsResult.TemplatesLoaded)
		}
	}()
}
