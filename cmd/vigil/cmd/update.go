package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/vigil/internal/update"
)

const autoInstallTimeout = 2 * time.Minute

var (
	checkOnly   bool
	forceUpdate bool
	updateTo    string
	autoUpdate  string
)

const (
	autoOn  = "on"
	autoOff = "off"
)

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Update vigil to the latest release",
	Long: `Download the latest vigil release from GitHub, verify its SHA-256 checksum
against an Ed25519-signed checksums.txt, and replace the running binary.

  vigil update                  install the latest release
  vigil update --check          only report whether a newer version exists
  vigil update --to v0.0.2      install a specific version (also to roll back)
  vigil update --force          reinstall even if already up to date
  vigil update --auto on|off    install new releases automatically after a command
                                finishes (off by default; takes effect on the next run)

vigil also tells you, at most once a day and only in an interactive terminal,
when a newer release is available. Set VIGIL_NO_UPDATE_CHECK=1 to turn that off.`,
	Args: cobra.NoArgs,
	RunE: runUpdate,
}

func init() {
	rootCmd.AddCommand(updateCmd)
	updateCmd.Flags().BoolVar(&checkOnly, "check", false, "Only check for a newer version; do not install it")
	updateCmd.Flags().BoolVar(&forceUpdate, "force", false, "Reinstall even when already on the requested version")
	updateCmd.Flags().StringVar(&updateTo, "to", "", "Install this version (for example v0.0.2) instead of the latest")
	updateCmd.Flags().StringVar(&autoUpdate, "auto", "", "Turn automatic updates on or off")
}

// currentVersion is the release this binary was built from. A `go install
// ...@vX.Y.Z` build carries its version in the module build info; a plain
// local build reports "dev".
func currentVersion() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			return v
		}
	}
	return version
}

func runUpdate(cmd *cobra.Command, _ []string) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if autoUpdate != "" {
		return setAutoUpdate(cmd, autoUpdate)
	}
	if updateTo != "" && checkOnly {
		return errors.New("--check cannot be combined with --to")
	}
	cur := currentVersion()
	client := update.Client{}

	var rel *update.Release
	var err error
	if updateTo != "" {
		rel, err = client.ByTag(ctx, updateTo)
	} else {
		rel, err = client.Latest(ctx)
	}
	if err != nil {
		return err
	}

	// A pinned version installs whenever it differs; "latest" only when newer.
	pinned := updateTo != ""
	needsInstall := forceUpdate || (pinned && rel.Tag != cur) || (!pinned && update.IsNewer(cur, rel.Tag))
	if !needsInstall {
		fmt.Fprintf(cmd.OutOrStdout(), "vigil %s is up to date (release: %s)\n", cur, rel.Tag)
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Version %s available (you have %s)\n", rel.Tag, cur)
	if checkOnly {
		fmt.Fprintln(cmd.OutOrStdout(), "Run `vigil update` to install it.")
		return nil
	}
	exe, err := installRelease(ctx, client, rel)
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Updated %s to %s\n", exe, rel.Tag)
	return nil
}

// installRelease downloads rel, verifies it and replaces the running binary.
func installRelease(ctx context.Context, client update.Client, rel *update.Release) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate vigil binary: %w", err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", fmt.Errorf("locate vigil binary: %w", err)
	}
	data, err := client.Download(ctx, rel)
	if err != nil {
		return "", err
	}
	if err := update.Replace(exe, data); err != nil {
		return "", err
	}
	return exe, nil
}

// setAutoUpdate stores the --auto preference.
func setAutoUpdate(cmd *cobra.Command, value string) error {
	if value != autoOn && value != autoOff {
		return fmt.Errorf("invalid --auto %q (want on or off)", value)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if err := update.SaveSettings(filepath.Join(home, ".vigil"), update.Settings{Auto: value == autoOn}); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Automatic updates are %s.\n", value)
	return nil
}

// updateNoticeSkipped lists commands that must not print a notice: stdio
// servers speak a protocol on the terminal, and `update` reports on its own.
var updateNoticeSkipped = map[string]bool{"mcp": true, "update": true, "completion": true, "help": true, "__complete": true}

// startUpdateNotice looks for a newer release in the background and returns a
// function that prints a one-line notice if one was found. It stays silent
// when output is not an interactive terminal, in CI, for dev builds, or when
// VIGIL_NO_UPDATE_CHECK is set.
func startUpdateNotice(args []string) (print func()) {
	noop := func() {}
	if os.Getenv(update.DisableEnv) != "" || os.Getenv("CI") != "" || !stderrIsTerminal() {
		return noop
	}
	if len(args) > 0 && updateNoticeSkipped[args[0]] {
		return noop
	}
	cur := currentVersion()
	home, err := os.UserHomeDir()
	if err != nil {
		return noop
	}
	stateDir := filepath.Join(home, ".vigil")
	result := make(chan string, 1)
	go func() {
		result <- update.NewNotice(stateDir, cur).Check(context.Background())
	}()
	return func() {
		select {
		case latest := <-result:
			if latest == "" {
				return
			}
			latest = strings.TrimSpace(latest)
			if update.LoadSettings(stateDir).Auto {
				autoInstall(latest, cur)
				return
			}
			fmt.Fprintf(os.Stderr, "\nA new vigil release is available: %s (you have %s). Run `vigil update` to upgrade.\n", latest, cur)
		default: // lookup still running: never make the user wait
		}
	}
}

func stderrIsTerminal() bool {
	info, err := os.Stderr.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// autoInstall installs tag after the user's command has finished, so it never
// delays or changes the run in progress. A failure is reported, not fatal.
func autoInstall(tag, cur string) {
	ctx, cancel := context.WithTimeout(context.Background(), autoInstallTimeout)
	defer cancel()
	client := update.Client{}
	rel, err := client.ByTag(ctx, tag)
	if err == nil {
		_, err = installRelease(ctx, client, rel)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "\nvigil: automatic update to %s failed: %v\n", tag, err)
		return
	}
	fmt.Fprintf(os.Stderr, "\nvigil updated from %s to %s (takes effect on the next run).\n", cur, tag)
}
