// scan_run.go — runScan: the cobra RunE handler for `vigil scan`.
// Adjudication logic is in scan_adjudicate.go; TUI output in scan_tui.go.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/TyrusRC/vigil/internal/core"
	vigilhttp "github.com/TyrusRC/vigil/internal/http"
	"github.com/TyrusRC/vigil/internal/reporting"
	"github.com/TyrusRC/vigil/internal/scanner"
	"github.com/TyrusRC/vigil/internal/session"
	uitui "github.com/TyrusRC/vigil/internal/tui"
	"github.com/TyrusRC/vigil/internal/webui"
	"github.com/spf13/cobra"
)

func runScan(cmd *cobra.Command, args []string) error {
	runStarted := time.Now()
	applyResourceLimits(cmd.Context())
	if listDetectors {
		printDetectorList(cmd.OutOrStdout())
		return nil
	}
	if err := applyConfigFile(cmd); err != nil {
		return err
	}

	oobCfg, err := resolveOOB(oobNamed(cmd))
	if err != nil {
		return err
	}

	// UI mode: web UI by default, headless for automation (praetor/CI).
	uitui.AutoDetect()
	if headlessMode {
		uitui.SetHeadless(true)
	}

	targets, err := collectTargets(args)
	if err != nil {
		return err
	}

	s := scanner.New()
	defer s.Close()

	// Scan database: every scan's tool runs, findings and reports go to one
	// shared SQLite file instead of a directory per scan.
	store, scanID := beginScan(dbPath, targets)
	defer store.Close()

	// Scan directory: where tools write their native output files (nikto.json,
	// sqlmap session, ...). --output-dir when given, else a temp dir that is
	// removed after a successful scan and kept (path printed) after a failure.
	scanDir, scanDirIsTemp, err := newScanDir(outputDir)
	if err != nil {
		return fmt.Errorf("create scan dir: %w", err)
	}
	keepScanDir := false
	if scanDirIsTemp {
		defer func() {
			if !keepScanDir {
				_ = os.RemoveAll(scanDir)
			}
		}()
	}

	// The live dashboard is opt-in (--ui); by default a scan is terminal-only
	// and its results are browsed later with `vigil web`.
	var (
		eventBus *webui.EventBus
		live     *liveState
	)
	if !headlessMode && useLiveUI {
		live, eventBus = startWebUI(webUIDeps{
			targets:        targets,
			scanDir:        scanDir,
			scanDirIsTemp:  scanDirIsTemp,
			store:          store,
			scanID:         scanID,
			fpDatabasePath: fpDatabasePath,
			proxy:          proxy,
			captureTraffic: captureTraffic,
			uiPort:         uiPort,
		})
	}

	for _, target := range targets {
		parsedURL, err := url.Parse(target)
		if err != nil || parsedURL.Host == "" {
			return fmt.Errorf("invalid target URL: %s (must include scheme, e.g. https://example.com)", target)
		}
		if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
			return fmt.Errorf("unsupported URL scheme %q: only http and https are supported", parsedURL.Scheme)
		}
	}

	if err := vigilhttp.ValidateProxy(proxy); err != nil {
		return err
	}
	// When a proxy is set but --insecure was not explicitly passed, auto-enable
	// TLS skip. The proxy (typically Burp) terminates TLS with its own CA, so
	// direct requests fail with x509 verification errors unless skipped.
	if proxy != "" && !insecure {
		insecure = true
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] --proxy set: auto-enabling --insecure (TLS verification skipped)\n")
		}
	}

	headerMap, err := parseHeaderArray(headers)
	if err != nil {
		return err
	}
	scanScope, err := buildScope(targets)
	if err != nil {
		return err
	}
	if err := resolveSpeed(cmd); err != nil {
		return err
	}

	// Smart auto-configuration: probe the target and auto-enable features.
	// Runs BEFORE validation so profile-derived level/risk are set first.
	autoConfig(cmd, targets, scanClient(scanScope).WithHeaders(headerMap).WithCookies(cookies))

	if level < 1 || level > 5 {
		return fmt.Errorf("level must be between 1 and 5, got %d", level)
	}
	if risk < 1 || risk > 3 {
		return fmt.Errorf("risk must be between 1 and 3, got %d", risk)
	}

	// CLI flag wins over env; missing flag falls back to VIGIL_LOGIN_PASS.
	if loginPass == "" {
		if env := os.Getenv("VIGIL_LOGIN_PASS"); env != "" {
			loginPass = env
		}
	}

	sessionCookies := cookies
	savedAlive := false
	if sessionName != "" {
		if len(targets) == 0 {
			return fmt.Errorf("--session needs a target to bind to")
		}
		var serr error
		if sessionCookies, serr = applySavedSession(sessionName, targets[0], cookies, headerMap); serr != nil {
			return serr
		}
		fmt.Fprintf(os.Stderr, "[*] Using saved session %q\n", sessionName)
		canary := sessionCheckURL
		if canary == "" {
			canary = targets[0]
		}
		probeCtx, probeCancel := context.WithTimeout(context.Background(), 20*time.Second)
		savedAlive = warnIfSessionExpired(probeCtx, canary, sessionCookies, scanClient(scanScope).WithHeaders(headerMap))
		probeCancel()
	}
	// A saved session that still works is reused; the login flags then only
	// serve to re-authenticate if the target logs the scanner out mid-scan.
	if loginURL != "" && sessionName != "" && savedAlive {
		fmt.Fprintln(os.Stderr, "[*] Saved session is still valid: login skipped (kept for re-authentication)")
	} else if loginURL != "" {
		loginCtx, loginCancel := context.WithTimeout(context.Background(), 60*time.Second)
		got, lerr := performLogin(loginCtx)
		loginCancel()
		if lerr != nil {
			return fmt.Errorf("login failed: %w", lerr)
		}
		sessionCookies = mergeCookies(cookies, got)
		if verbose {
			fmt.Fprintln(os.Stderr, "[*] Authenticated: scanning with captured session")
		}
	}

	config := &scanner.Config{
		Timeout:        timeout,
		Concurrency:    concurrency,
		Verbose:        verbose,
		Headers:        headerMap,
		Cookies:        sessionCookies,
		UserAgent:      userAgent,
		Data:           data,
		Method:         method,
		ProxyURL:       proxy,
		Insecure:       insecure,
		OutputDir:      scanDir,
		Store:          store,
		ScanID:         scanID,
		CheckpointPath: checkpointPath,
		ResumePath:     resumePath,
	}
	if eventBus != nil {
		config.OnFinding = func(f *core.Finding) {
			live.Append(f)
			eventBus.PublishFinding(f)
		}
	}
	s.SetConfig(config)

	internalConfig := scanner.DefaultInternalConfig()
	if profile != "" {
		p := scanner.GetProfile(profile)
		internalConfig = p.Config
	}
	if err := applyCLIFlags(internalConfig); err != nil {
		return err
	}
	if err := applySkip(internalConfig, skipDetectors); err != nil {
		return err
	}
	internalOnlyAsked := internalOnly // --safe sets it too
	if safeMode {
		applySafe(internalConfig, os.Stderr)
	}
	if config.ZAP, err = zapSettings(internalOnlyAsked, profile, internalConfig, os.Stderr); err != nil {
		return err
	}
	oobCfg.apply(internalConfig)
	internalConfig.Scope = scanScope
	if ratePerSec > 0 {
		internalConfig.RateLimitPerSec = ratePerSec
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] Rate limit: %.2f req/s\n", ratePerSec)
		}
	}
	// When a login was performed, keep that session alive for the scan: poll a
	// canary (an authenticated-only URL, default the first target) and re-run the
	// login on logout. --login-success is the authenticated marker.
	refreshers, rerr := buildRefreshers()
	if rerr != nil {
		return rerr
	}
	if loginURL != "" || len(refreshers) > 0 {
		canary := sessionCheckURL
		if canary == "" && len(targets) > 0 {
			canary = targets[0]
		}
		var reauth session.ReauthFunc
		if loginURL != "" {
			reauth = performLogin
		}
		live := session.New(sessionCookies, reauth, canary, loginSuccess)
		for _, r := range refreshers {
			live.AddRefresh(r)
		}
		// Fetch the first tokens now so the very first request carries them.
		initCtx, initCancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := live.RefreshHeaders(initCtx); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Initial token fetch failed: %v\n", err)
		}
		initCancel()
		internalConfig.Session = live
		internalConfig.SessionCheckInterval = sessionCheckInterval
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] Session keepalive: canary=%s marker=%q every %s\n",
				canary, loginSuccess, sessionCheckInterval)
		}
	}
	if verbose && internalConfig.EnableJSDep {
		if internalConfig.NVDAPIKey != "" {
			fmt.Fprintln(os.Stderr, "[*] NVD: authenticated tier (~50 req/30s)")
		} else {
			fmt.Fprintln(os.Stderr, "[*] NVD: anonymous tier (~5 req/30s; pass --nvd-api-key or set NVD_API_KEY for higher limit)")
		}
	}
	internalConfig.Verbose = verbose
	if eventBus != nil {
		internalConfig.OnFinding = func(f *core.Finding) {
			live.Append(f)
			eventBus.PublishFinding(f)
		}
	}

	if dryRun {
		printDryRun(targets, internalConfig)
		return nil
	}

	if !noRedact {
		config.Redact = func(f core.Findings) {
			newRedactor(targets, headerMap, []string{sessionCookies}, internalConfig.Session).Findings(f)
		}
	}
	if err := s.SetInternalConfig(internalConfig); err != nil {
		return fmt.Errorf("configure scanner: %w", err)
	}

	for _, target := range targets {
		if err := s.AddTarget(target); err != nil {
			return fmt.Errorf("invalid target: %w", err)
		}
	}

	if !internalOnly {
		registerTools(s, internalConfig)
	}

	// --timeout is the total run time: verification gets its share up front so
	// a scan that uses all of its time cannot push the run past the limit.
	scanBudget, verifyBudget := splitTimeout(timeout, verifyFindings)
	ctx, cancel := context.WithTimeout(context.Background(), scanBudget)
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-sigChan:
			fmt.Fprintln(os.Stderr, "\nReceived interrupt, stopping scan...")
			cancel()
		case <-ctx.Done():
		}
		signal.Stop(sigChan)
	}()

	formats, err := resolveFormats(formatList, jsonOutput, htmlOutput)
	if err != nil {
		return err
	}
	if verr := validateOutput(formats, outputDir); verr != nil {
		return verr
	}

	// stdout carries the report. When that is a machine format, everything meant
	// for people goes to stderr.
	humanOut := io.Writer(os.Stdout)
	if jsonOutput || (outputDir == "" && formats[0] != "text" && formats[0] != "md") {
		humanOut = os.Stderr
	}

	// Print the human banner only when emitting the default text report to stdout.
	if outputDir == "" && len(formats) == 1 && formats[0] == "text" {
		if len(targets) == 1 {
			printScanHeader(targets[0])
		} else {
			printScanHeader(fmt.Sprintf("%d targets", len(targets)))
		}
	}

	result, err := s.Scan(ctx)
	if err != nil {
		if scanDirIsTemp {
			keepScanDir = true
			fmt.Fprintf(os.Stderr, "[!] Scan failed; partial output kept in %s\n", scanDir)
		}
		return fmt.Errorf("scan failed: %w", err)
	}
	if live != nil {
		live.SetStatus("complete")
		live.Replace(result.Findings)
	}

	result.Authenticated = sessionCookies != "" || loginURL != "" || sessionName != "" || hasAuthorization(headerMap)

	liveCookie := sessionCookies
	if internalConfig.Session != nil {
		liveCookie = internalConfig.Session.Cookie()
	}
	if result.Authenticated {
		liveHeaders := make(map[string]string, len(headerMap))
		for k, v := range headerMap {
			liveHeaders[k] = v
		}
		if internalConfig.Session != nil {
			for k, v := range internalConfig.Session.Headers() {
				liveHeaders[k] = v
			}
		}
		markAuthRequired(context.Background(), result.Findings, liveCookie, liveHeaders, scanClient(scanScope))
	}

	if saveSessionName != "" && len(targets) > 0 {
		live := liveCookie
		if serr := saveLiveSession(saveSessionName, targets[0], live, headerMap); serr != nil {
			fmt.Fprintf(os.Stderr, "[!] Could not save session %q: %v\n", saveSessionName, serr)
		} else {
			fmt.Fprintf(os.Stderr, "[+] Saved session %q — reuse it with: vigil scan --session %s\n", saveSessionName, saveSessionName)
		}
	}

	if verifyFindings {
		// The scan context may already be spent (a scan that ran to its
		// timeout), which would silently skip every verification round.
		verifyCtx, verifyCancel := context.WithTimeout(context.Background(), verifyBudget)
		runVerification(verifyCtx, result.Findings, scanClient(scanScope).WithHeaders(headerMap).WithCookies(liveCookie))
		verifyCancel()
	}

	// From here on findings leave the process: adjudication, database, reports,
	// issue trackers. Credentials stay behind.
	if !noRedact {
		redactResult(result, newRedactor(targets, headerMap, []string{sessionCookies}, internalConfig.Session))
	}

	// Haruspex adjudication: a FAIL-OPEN triage pass that annotates each finding with a
	// "real finding" probability (and flags likely noise for review) AFTER verification.
	// It only annotates — it never drops or reorders a finding, so it cannot cause a
	// missed finding. No engine configured / unreachable -> findings untouched.
	// Use a fresh context — the scan context may already be expired.
	// --safe keeps findings on this machine.
	if !safeMode {
		adjCtx, adjCancel := context.WithTimeout(context.Background(), 90*time.Second)
		adjudicateFindings(adjCtx, result.Findings)
		adjCancel()
	}

	// FP feedback: downgrade findings that match past false positives.
	// Fall back to the conventional .vigil-fp.json when --fp-database is unset,
	// so marks made from the web UI apply to subsequent scans in the same dir.
	fpApplyPath := fpDatabasePath
	if fpApplyPath == "" {
		if _, err := os.Stat(".vigil-fp.json"); err == nil {
			fpApplyPath = ".vigil-fp.json"
		}
	}
	if fpApplyPath != "" {
		fpDB := scanner.LoadFPFeedback(fpApplyPath)
		suppressed := fpDB.ApplyToFindings(result.Findings)
		if verbose && suppressed > 0 {
			fmt.Fprintf(os.Stderr, "[*] FP feedback: suppressed %d known false positives from %s\n",
				suppressed, fpApplyPath)
		}
	}

	// Confidence threshold: filter out low-confidence findings for enterprise.
	if minConfidence != "" {
		before := len(result.Findings)
		result.Findings = filterByConfidence(result.Findings, minConfidence)
		if verbose && before != len(result.Findings) {
			fmt.Fprintf(os.Stderr, "[*] Confidence filter (>=%s): %d → %d findings\n",
				minConfidence, before, len(result.Findings))
		}
	}

	printTUIFindings(result.Findings)
	printTUISummary(result)

	// Coverage summary: show what was tested and what was skipped so the
	// result is never silently incomplete.
	var covSummary scanner.CoverageSummary
	if ct := s.CoverageData(); ct != nil {
		covSummary = ct.Summary()
	}
	printCoverageSummary(result, internalConfig, covSummary, errors.Is(ctx.Err(), context.DeadlineExceeded), targets)
	fmt.Fprintf(os.Stderr, "  Run time:           %s in total (crawl, discovery, tests, verification and scoring)\n", time.Since(runStarted).Round(time.Second))

	// Write detailed coverage data if requested.
	if coveragePath != "" {
		if ct := s.CoverageData(); ct != nil {
			if err := ct.WriteJSON(coveragePath); err != nil {
				fmt.Fprintf(os.Stderr, "[!] Coverage write failed: %v\n", err)
			} else if verbose {
				sum := ct.Summary()
				fmt.Fprintf(os.Stderr, "[*] Coverage data: %d params × %d detectors → %s\n",
					sum.UniqueParams, len(sum.DetectorsUsed), coveragePath)
			}
		}
	}

	report := reporting.NewReport(result)

	// Persist: findings and the JSON + HTML reports are stored in the scan
	// database so results are never lost, whatever --format asks for. The text
	// report still goes to stdout as before.
	if scanID != "" {
		if err := persistScan(store, scanID, report, result.Findings); err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		} else {
			printTUIAutoSave(fmt.Sprintf("scan %[1]s — vigil history show %[1]s  ·  browse in the browser: vigil web", shortID(scanID)))
		}
	}

	if err := writeReports(report, formats, outputDir); err != nil {
		return err
	}

	// --json means JSON on stdout, whether or not files were written too.
	if jsonOutput && outputDir != "" {
		if err := report.WriteJSON(os.Stdout); err != nil {
			return fmt.Errorf("write JSON to stdout: %w", err)
		}
	}

	if complianceSpec != "" {
		if err := runCompliance(result.Findings, complianceSpec, outputDir, humanOut); err != nil {
			return err
		}
	}

	if err := runExport(context.Background(), result.Findings, humanOut); err != nil {
		return err
	}

	gateFindings := result.Findings
	if baselinePath != "" {
		baseline, berr := reporting.LoadBaselineFindings(baselinePath)
		if berr != nil {
			return berr
		}
		delta := reporting.DiffFindings(baseline, result.Findings)
		printDelta(delta)
		if failOnNew {
			gateFindings = delta.New
		}
	}

	fail, count, gerr := evaluateGate(gateFindings, failOn)
	if gerr != nil {
		return gerr
	}
	if fail {
		threshold, _ := core.ParseSeverity(failOn)
		return &gateError{Threshold: threshold, Count: count}
	}

	// When web UI is active, keep the server alive so the user can
	// browse results. Wait for Ctrl+C.
	if eventBus != nil {
		eventBus.PublishComplete(map[string]interface{}{
			"findings": len(result.Findings),
			"duration": result.Duration.String(),
		})
		fmt.Fprintf(os.Stderr, "\n  Scan complete. Web UI at http://localhost:%d — press Ctrl+C to exit.\n", uiPort)
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		fmt.Fprintln(os.Stderr, "\n  Shutting down.")
	}
	return nil
}
