package scanner

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/TyrusRC/vigil/internal/analysis"
	"github.com/TyrusRC/vigil/internal/checkpoint"
	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/detection/techstack"
	"github.com/TyrusRC/vigil/internal/tools"
	"github.com/TyrusRC/vigil/internal/zap"
)

// Scan executes the scan against all targets.
func (s *Scanner) Scan(ctx context.Context) (*ScanResult, error) {
	s.mu.RLock()
	targets := s.targets
	registeredTools := s.tools
	config := s.config
	enableInternal := s.enableInternal
	internalScanner := s.internalScanner
	s.mu.RUnlock()

	if len(targets) == 0 {
		return nil, fmt.Errorf("no targets specified")
	}

	result := &ScanResult{
		Targets:   make([]string, len(targets)),
		Findings:  make(core.Findings, 0),
		StartTime: time.Now(),
	}

	for i, t := range targets {
		result.Targets[i] = t.URL()
	}

	status := newRunStatus(targets)

	scanCtx, cancel := context.WithTimeout(ctx, config.Timeout)
	defer cancel()

	// Collect findings and errors from all tools. Both channels are drained
	// by dedicated collector goroutines started before any producers, so a
	// burst of errors (or findings) exceeding the channel buffer cannot
	// block producer goroutines and wedge wg.Wait().
	findingsChan := make(chan *core.Finding, 100)
	errorsChan := make(chan string, 10)

	// onFinding streams findings from external tools to the live UI. The
	// internal scanner fires its own OnFinding callback inline (see
	// internal_scanner_scan.go), so we skip those here to avoid double events.
	onFinding := config.OnFinding

	var collectWg sync.WaitGroup
	collectWg.Add(2)
	go func() {
		defer collectWg.Done()
		for f := range findingsChan {
			result.Findings = append(result.Findings, f)
		}
	}()
	go func() {
		defer collectWg.Done()
		for e := range errorsChan {
			result.Errors = append(result.Errors, e)
		}
	}()

	semaphore := make(chan struct{}, config.Concurrency)

	var wg sync.WaitGroup
	var resultMu sync.Mutex

	// OWASP ZAP runs next to the internal scanner; both share the rate limit.
	if config.ZAP != nil {
		client, sc := zapClient(internalScanner, config)
		wg.Add(1)
		go func() {
			defer wg.Done()
			ran := runZAP(scanCtx, *config.ZAP, client, sc, targets, status,
				func(f *core.Finding) {
					if onFinding != nil {
						onFinding(f)
					}
					findingsChan <- f
				},
				func(message string) { errorsChan <- message })
			resultMu.Lock()
			defer resultMu.Unlock()
			if ran {
				result.ToolsRun++
			} else {
				result.ToolsSkipped++
			}
		}()
	}

	// Phase 1: Run internal scanner (discovery + native detection).
	if enableInternal {
		if internalScanner == nil {
			var err error
			internalConfig := DefaultInternalConfig()
			internalConfig.Verbose = config.Verbose
			config.browserTransport(internalConfig)
			internalScanner, err = NewInternalScanner(internalConfig)
			if err != nil {
				errorsChan <- fmt.Sprintf("internal-scanner: %v", err)
				for _, t := range targets {
					status.problem(t.URL(), StopError, fmt.Sprintf("internal scanner: %v", err))
				}
			}
		}

		if internalScanner != nil {
			// A new run starts with nothing queued; the dedup of shared
			// parameters only applies across the targets of one run.
			internalScanner.resetScheduledParams()
			internalScanner.discoveryByOrigin.Range(func(k, _ any) bool { internalScanner.discoveryByOrigin.Delete(k); return true })
			resultMu.Lock()
			result.ToolsRun++
			resultMu.Unlock()
			wg.Add(1)

			go func() {
				defer wg.Done()

				// The crawl runs before any page scan: it needs the login, proxy
				// and headers too.
				applyScanConfigInPlace(internalScanner.client, config)
				applyTransportConfig(internalScanner.infraClient, config)
				scanTargets := expandWithCrawl(scanCtx, internalScanner, targets, config.Verbose, func(seed string, err error) {
					errorsChan <- fmt.Sprintf("spa-crawler: %v", err)
					status.problem(seed, StopError, fmt.Sprintf("crawl: %v", err))
				})

				// Whatever ends the loop early leaves the rest of the pages untested.
				next := 0
				defer func() {
					for _, t := range scanTargets[next:] {
						status.problem(t.URL(), stopReasonOf(scanCtx), "not scanned: the run ended first")
					}
				}()

				select {
				case semaphore <- struct{}{}:
					defer func() { <-semaphore }()
				case <-scanCtx.Done():
					return
				}

				cp, cpErr := checkpoint.Load(config.ResumePath)
				if cpErr != nil {
					errorsChan <- fmt.Sprintf("checkpoint: %v", cpErr)
					cp, _ = checkpoint.Load("")
				}
				for _, f := range cp.Findings {
					findingsChan <- f
				}

				for i, target := range scanTargets {
					select {
					case <-scanCtx.Done():
						return
					default:
					}

					if cp.Done(target.URL()) {
						if config.Verbose {
							fmt.Fprintf(os.Stderr, "[*] resume: skipping already-scanned %s\n", target.URL())
						}
						status.page(target.URL(), "", nil, nil) // only complete pages are recorded
						next = i + 1
						continue
					}

					targetCtx, targetCancel := targetTimeContext(scanCtx, i, len(scanTargets))
					internalResult, err := internalScanner.Scan(targetCtx, target, config)
					targetCancel()
					next = i + 1
					if err != nil {
						errorsChan <- fmt.Sprintf("internal-scanner: %v", err)
						status.page(target.URL(), StopError, []string{err.Error()}, nil)
						continue
					}
					status.page(target.URL(), internalResult.StopReason, internalResult.Errors, internalResult.UntestedParameters)
					for _, e := range internalResult.Errors {
						errorsChan <- target.URL() + ": " + e
					}

					for _, finding := range internalResult.Findings {
						findingsChan <- finding
					}

					// A page that was cut short is scanned again on resume.
					if config.CheckpointPath != "" && internalResult.StopReason == "" {
						if err := cp.Record(config.CheckpointPath, target.URL(), internalResult.Findings); err != nil {
							errorsChan <- fmt.Sprintf("checkpoint: %v", err)
						}
					}

					if internalResult.Technologies != nil && internalScanner.techDetector != nil {
						for _, tech := range internalResult.Technologies.Technologies {
							implications := internalScanner.techDetector.GetSecurityImplications(tech.Name)
							if len(implications.CommonVulnerabilities) > 0 {
								finding := core.NewFinding(
									fmt.Sprintf("Technology Detected: %s", tech.Name),
									core.SeverityInfo,
								)
								finding.URL = target.URL()
								finding.Description = fmt.Sprintf("%s detected. Potential vulnerabilities: %s",
									tech.String(), strings.Join(implications.CommonVulnerabilities[:min(3, len(implications.CommonVulnerabilities))], ", "))
								finding.Tool = "techstack-detector"
								findingsChan <- finding
							}
						}
						// Tech-to-CVE correlation: emit findings for known CVEs
						// matching the detected technology + version.
						for _, cveFinding := range techstack.CorrelateCVEs(internalResult.Technologies, target.URL()) {
							findingsChan <- cveFinding
						}
					}
				}
			}()
		}
	}

	// Phase 2: Smart dispatch — use discovery results to select the right
	// external tools for each target, instead of running all tools blindly.
	registry := tools.NewRegistry(registeredTools)
	dispatcher := tools.NewDispatcher(registry, config.Verbose, config.Thorough)

	// Count registered tools that cannot run (binary not installed) so the
	// report shows "N skipped" rather than silently omitting them.
	for _, t := range registeredTools {
		if !t.IsAvailable() {
			resultMu.Lock()
			result.ToolsSkipped++
			resultMu.Unlock()
		}
	}

	for _, target := range targets {
		select {
		case <-scanCtx.Done():
			status.problem(target.URL(), stopReasonOf(scanCtx), "external tools not run: the scan ended first")
			continue
		default:
		}

		baseReq := tools.NewToolRequest(target.URL()).
			WithTimeout(config.Timeout).
			WithMethod(config.Method).
			WithHeaders(config.Headers)

		if config.Cookies != "" {
			baseReq.WithCookies(config.Cookies)
		}
		if config.Data != "" {
			baseReq.WithData(config.Data)
		}
		if config.ProxyURL != "" {
			baseReq.WithProxy(config.ProxyURL)
		}
		if config.OutputDir != "" {
			baseReq.OutputDir = config.OutputDir
		}

		scanContext := s.buildScanContext(target)
		tasks := dispatcher.Dispatch(baseReq, scanContext)

		for _, task := range tasks {
			resultMu.Lock()
			result.ToolsRun++
			resultMu.Unlock()
			wg.Add(1)

			go func(tt tools.ToolTask) {
				defer wg.Done()

				select {
				case semaphore <- struct{}{}:
					defer func() { <-semaphore }()
				case <-scanCtx.Done():
					status.problem(tt.Request.Target, stopReasonOf(scanCtx), tt.Tool.Name()+": not run, the scan ended first")
					return
				}

				toolResult, err := tt.Tool.Execute(scanCtx, tt.Request)

				// Record every tool run (raw output + parsed metadata) in the
				// shared SQLite log, even on error/timeout so partial output
				// is kept.
				config.Store.RecordToolRun(config.ScanID, tt.Request.Target, tt.Tool.Name(), toolResult)

				if err != nil {
					errorsChan <- fmt.Sprintf("%s: %v", tt.Tool.Name(), err)
					reason := stopReasonOf(scanCtx)
					if reason == "" {
						reason = StopError
					}
					status.problem(tt.Request.Target, reason, fmt.Sprintf("%s: %v", tt.Tool.Name(), err))
					return
				}

				for _, finding := range toolResult.Findings {
					if onFinding != nil {
						onFinding(finding)
					}
					findingsChan <- finding
				}
			}(task)
		}
	}

	wg.Wait()
	close(findingsChan)
	close(errorsChan)
	collectWg.Wait()

	// Native detectors, the template engine and external tools overlap;
	// merge them by canonical bug identity, not just exact type+URL.
	result.Findings = zap.Consolidate(result.Findings)
	for _, f := range result.Findings {
		f.AssignIdentity() // before Present rewrites the labels
	}
	analysis.Present(result.Findings)
	result.Findings.SortBySeverity()

	result.TargetStatus, result.StopReason = status.finish()
	result.Complete = result.StopReason == ""
	warnIncomplete(result.TargetStatus)

	result.EndTime = time.Now()
	result.Duration = result.EndTime.Sub(result.StartTime)

	return result, nil
}

// buildScanContext creates a ScanContext from the internal scanner's
// discovery results for a target. External tools use this to focus on
// the right endpoints and parameters.
func (s *Scanner) buildScanContext(target *core.Target) *tools.ScanContext {
	s.mu.RLock()
	internal := s.internalScanner
	s.mu.RUnlock()

	if internal == nil {
		return nil
	}

	ctx := &tools.ScanContext{}

	if internal.techDetector != nil {
		for _, tech := range internal.Technologies {
			ctx.Technologies = append(ctx.Technologies, tech)
			lower := strings.ToLower(tech)
			if strings.Contains(lower, "wordpress") {
				ctx.IsWordPress = true
			}
			if strings.Contains(lower, "graphql") {
				ctx.HasGraphQL = true
			}
			if strings.Contains(lower, "nginx") || strings.Contains(lower, "apache") || strings.Contains(lower, "iis") {
				ctx.ServerSoftware = tech
			}
		}
	}

	if internal.discoveredURLs != nil {
		ctx.DiscoveredURLs = internal.discoveredURLs
	}

	if internal.injectionCandidates != nil {
		for _, c := range internal.injectionCandidates {
			ctx.InjectionCandidates = append(ctx.InjectionCandidates, tools.InjectionCandidate{
				URL:       c.URL,
				Parameter: c.Parameter,
				Method:    c.Method,
				Location:  c.Location,
				VulnClass: c.VulnClass,
				Evidence:  c.Evidence,
				DBMS:      c.DBMS,
			})
		}
	}

	return ctx
}

// targetTimeContext budgets one target's share of the time left. index is its
// position in targets (0-based); total is len(targets).
//
// The first target — usually the site root, with the most parameters and the
// discovery pipeline's own cost — keeps half of the time left, same as before
// this function existed: it must not be squeezed down to a sliver just
// because the crawl found many other pages. Every other target splits what
// remains evenly by how many are still to come, so a site with a long tail of
// crawled pages doesn't starve the later ones down to 0s the way a repeated
// halving would. The last target always keeps whatever remains.
func targetTimeContext(ctx context.Context, index, total int) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	remaining := total - index
	if !ok || remaining <= 1 {
		return ctx, func() {}
	}
	left := time.Until(deadline)
	var budget time.Duration
	if index == 0 {
		budget = left / 2
	} else {
		budget = left / time.Duration(remaining)
	}
	return context.WithTimeout(ctx, budget)
}
