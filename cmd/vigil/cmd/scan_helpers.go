package cmd

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/scanner"
	"github.com/TyrusRC/vigil/internal/tools/arjun"
	"github.com/TyrusRC/vigil/internal/tools/commix"
	"github.com/TyrusRC/vigil/internal/tools/dalfox"
	"github.com/TyrusRC/vigil/internal/tools/feroxbuster"
	"github.com/TyrusRC/vigil/internal/tools/gau"
	"github.com/TyrusRC/vigil/internal/tools/ghauri"
	"github.com/TyrusRC/vigil/internal/tools/katana"
	"github.com/TyrusRC/vigil/internal/tools/nikto"
	"github.com/TyrusRC/vigil/internal/tools/nuclei"
	"github.com/TyrusRC/vigil/internal/tools/sqlmap"
	"github.com/TyrusRC/vigil/internal/tools/wpscan"
	uitui "github.com/TyrusRC/vigil/internal/tui"
)

// collectTargets gathers target URLs from CLI args, a file, or stdin.
func collectTargets(args []string) ([]string, error) {
	if targetList != "" {
		f, err := os.Open(targetList)
		if err != nil {
			return nil, fmt.Errorf("cannot open target list file: %w", err)
		}
		defer f.Close()
		targets := readTargetsFromReader(f)
		if len(targets) == 0 {
			return nil, fmt.Errorf("no valid targets found in %s", targetList)
		}
		return targets, nil
	}

	if len(args) > 0 {
		return []string{args[0]}, nil
	}

	stat, err := os.Stdin.Stat()
	if err == nil && stat.Mode()&os.ModeCharDevice == 0 {
		targets := readTargetsFromReader(os.Stdin)
		if len(targets) > 0 {
			return targets, nil
		}
	}

	if len(cfgFileTargets) > 0 {
		return cfgFileTargets, nil
	}

	return nil, fmt.Errorf("no targets provided: specify a URL argument, use --list, --config, or pipe URLs via stdin")
}

// readTargetsFromReader reads URLs from an io.Reader, one per line.
// Empty lines and lines starting with '#' are skipped.
func readTargetsFromReader(r *os.File) []string {
	var targets []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		targets = append(targets, line)
	}
	return targets
}

// registerTools wires the external tool wrappers (SQLMap, Nuclei) onto
// the scanner. Tools whose binaries are not on PATH register but
// gracefully no-op at scan time. cfg carries the OOB settings the external
// tools must follow; nil when only listing the tools.
func registerTools(s *scanner.Scanner, cfg *scanner.InternalScanConfig) {
	sqlmapTool := sqlmap.New().WithOptions(sqlmap.Options{
		Level:   level,
		Risk:    risk,
		Threads: concurrency,
	})
	s.RegisterTool(sqlmapTool)

	if useNucleiBinary {
		nucleiTool := nuclei.New()
		if nucleiTool.IsAvailable() {
			opts := nucleiTool.DefaultOptions()
			tplPaths := templateDirs
			if len(tplPaths) == 0 {
				tplPaths = discoverTemplatePaths()
			}
			if len(tplPaths) > 0 {
				opts.TemplatePaths = tplPaths
			}
			if nucleiTags != "" {
				opts.Tags = splitCSV(nucleiTags)
			}
			if nucleiSev != "" {
				opts.Severity = splitCSV(nucleiSev)
			}
			if cfg != nil {
				opts.NoInteractsh = !cfg.EnableOOB
				// nuclei does not verify the server's certificate, so it
				// never gets the token, and without it cannot use the server.
				switch {
				case cfg.OOBServer == "":
				case cfg.OOBToken == "":
					opts.InteractshURL = cfg.OOBServer
				case cfg.EnableOOB:
					opts.NoInteractsh = true
					fmt.Fprintln(os.Stderr, "[!] nuclei runs without OOB testing: vigil does not pass it the OOB token")
				}
			}
			nucleiTool.WithOptions(opts)
			s.RegisterTool(nucleiTool)
		}
	}

	// Dalfox — XSS scanner with config-aware workers
	dalfoxTool := dalfox.New().WithOptions(dalfox.Options{
		Timeout: 10,
		Workers: concurrency,
	})
	s.RegisterTool(dalfoxTool)

	// Commix — command injection
	commixTool := commix.New()
	s.RegisterTool(commixTool)

	// Ghauri — fast SQLi scanner (alternative to sqlmap)
	ghauriTool := ghauri.New().WithOptions(ghauri.Options{
		Level:   level,
		Risk:    risk,
		Threads: concurrency,
	})
	s.RegisterTool(ghauriTool)

	// Nikto — web server scanner
	niktoTool := nikto.New()
	s.RegisterTool(niktoTool)

	// WPScan — WordPress scanner
	wpscanTool := wpscan.New()
	s.RegisterTool(wpscanTool)

	// ── Discovery tools (thorough profile dispatches these) ──

	// Feroxbuster — directory fuzzing
	s.RegisterTool(feroxbuster.New())

	// Arjun — hidden parameter discovery
	s.RegisterTool(arjun.New())

	// Katana — advanced web crawler
	s.RegisterTool(katana.New())

	// Gau — historical URL discovery
	s.RegisterTool(gau.New())
}

// parseHeaderArray parses repeated 'Key: Value' header flags into a map.
// Used by --auth-a-header / --auth-b-header to build the per-identity
// header set for the two-identity IDOR probe. Empty input returns a
// non-nil empty map so callers can safely range over it.
func parseHeaderArray(raw []string) (map[string]string, error) {
	out := make(map[string]string, len(raw))
	for _, h := range raw {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("malformed header %q: must be in 'Key: Value' format", h)
		}
		out[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
	}
	return out, nil
}

// splitCSV splits a comma-separated string into a trimmed, non-empty slice.
func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := parts[:0]
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func printScanHeader(target string) {
	if uitui.IsEnabled() {
		uitui.Banner(currentVersion())
		uitui.Target(target)
		fmt.Fprintln(os.Stderr)
	} else {
		fmt.Fprintf(os.Stderr, "vigil scan — %s\n", target)
	}
}

// filterByConfidence removes findings whose confidence is below the
// given threshold. The ranking is: confirmed > high > medium > low.
func filterByConfidence(findings core.Findings, threshold string) core.Findings {
	rank := map[core.Confidence]int{
		core.ConfidenceConfirmed: 4,
		core.ConfidenceHigh:      3,
		core.ConfidenceMedium:    2,
		core.ConfidenceLow:       1,
	}
	minRank := rank[core.Confidence(threshold)]
	if minRank == 0 {
		return findings // unknown threshold, return all
	}
	var out core.Findings
	for _, f := range findings {
		if rank[f.Confidence] >= minRank {
			out = append(out, f)
		}
	}
	return out
}
