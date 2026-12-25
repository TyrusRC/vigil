package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"reflect"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/vigil/internal/scanner"
	"github.com/TyrusRC/vigil/internal/zap"
)

var (
	noZAP       bool
	zapDir      string
	zapMemoryMB int
	zapArchive  string
)

func addZAPFlags(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&noZAP, "no-zap", false, "Scan without OWASP ZAP. By default it is part of the scan, and a scan that cannot run it is incomplete")
	cmd.Flags().StringVar(&zapDir, "zap-dir", "", "Directory of the OWASP ZAP installation (default: $"+zap.EnvDir+", else ~/.vigil/zap)")
	cmd.Flags().IntVar(&zapMemoryMB, "zap-memory", zap.DefaultMemoryMB, "Java heap limit for OWASP ZAP in MB (512-4096); it uses about 300 MB more in total")
}

// handleSignals ends the scan on the first signal. On one that comes when the
// scan is already ending it exits at once, but not without killing OWASP ZAP and
// deleting its files, which hold the session.
func handleSignals(signals <-chan os.Signal, ctx context.Context, cancel context.CancelFunc, exit func(int)) {
	for s := range signals {
		if ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "\nReceived interrupt, stopping scan...")
			cancel()
			continue
		}
		zap.CleanUp()
		code := 1
		if n, ok := s.(syscall.Signal); ok {
			code = 128 + int(n)
		}
		exit(code)
		return
	}
}

// zapSettings returns how OWASP ZAP takes part in a scan, or nil when it is
// off. It must run after --safe has been applied to cfg.
func zapSettings(off, allowDestructive bool, profile string, cfg *scanner.InternalScanConfig, log io.Writer) (*zap.Settings, error) {
	if off {
		fmt.Fprintln(log, "[*] OWASP ZAP is turned off for this scan")
		return nil, nil
	}
	s := &zap.Settings{
		Dir:              zapDir,
		MemoryMB:         zapMemoryMB,
		Passive:          profile == "passive",
		Safe:             cfg.Safe,
		SubmitForms:      cfg.SubmitForms,
		AllowDestructive: allowDestructive && !cfg.Safe,
		Log:              log,
	}
	switch profile {
	case "quick":
		s.Strength = zap.StrengthLow
	case "thorough":
		s.Strength = zap.StrengthHigh
	}
	for _, note := range s.Select(skippedClasses(profile, cfg), cfg.OnlyTests, cfg.OnlyParams) {
		fmt.Fprintln(log, "[!] "+note)
	}
	return s, s.Validate()
}

// skippedClasses names the detector classes that run in this profile but were
// turned off for the scan (--skip, --no-<class>, the API's detectors). What
// --safe turns off does not count: ZAP has its own limits for that.
func skippedClasses(profile string, cfg *scanner.InternalScanConfig) []string {
	base := scanner.GetProfile(profile).Config
	safe := map[string]bool{}
	if cfg.Safe {
		for _, fields := range unsafeChecks {
			for _, f := range fields {
				safe[f] = true
			}
		}
	}
	on, now := reflect.ValueOf(base).Elem(), reflect.ValueOf(cfg).Elem()
	var out []string
	for _, c := range detectorClasses {
		if f := on.FieldByName(c.field); f.IsValid() && f.Bool() && !now.FieldByName(c.field).Bool() && !safe[c.field] {
			out = append(out, c.name)
		}
	}
	return out
}

var toolsInstallCmd = &cobra.Command{
	Use:   "install zap",
	Short: "Install OWASP ZAP, which is part of every scan",
	Long: fmt.Sprintf(`Download OWASP ZAP %s from its GitHub release, check its SHA-256 against the
value built into vigil, and unpack it into ~/.vigil/zap (or --dir).

ZAP needs Java %d or later, which vigil does not install:
  Debian/Ubuntu  apt install openjdk-17-jre-headless
  Fedora         dnf install java-17-openjdk-headless
  macOS          brew install openjdk@17
or unpack a JRE anywhere and point JAVA_HOME at it.`, zap.Version, zap.MinJava),
	Args:      cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
	ValidArgs: []string{"zap"},
	RunE: func(cmd *cobra.Command, _ []string) error {
		cmd.SilenceUsage = true
		dir, err := zap.Fetch(cmd.Context(), zapDir, zapArchive)
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Installed OWASP ZAP %s in %s\n", zap.Version, dir)
		if _, err := zap.Find(cmd.Context(), dir); err != nil {
			return err
		}
		return nil
	},
}

func init() {
	toolsCmd.AddCommand(toolsInstallCmd)
	toolsInstallCmd.Flags().StringVar(&zapDir, "dir", "", "Install here instead of ~/.vigil/zap; pass the same directory to scans with --zap-dir or $"+zap.EnvDir)
	toolsInstallCmd.Flags().StringVar(&zapArchive, "from", "", "Use this local copy of the release archive instead of downloading it")
}
