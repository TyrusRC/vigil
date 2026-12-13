package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/vigil/internal/update"
)

var checkOnly bool

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Update vigil to the latest release",
	Long: `Download the latest vigil release from GitHub, verify its SHA-256 checksum
and replace the running binary. Use --check to only report whether a newer
version exists.

vigil also tells you, at most once a day and only in an interactive terminal,
when a newer release is available. Set VIGIL_NO_UPDATE_CHECK=1 to turn that off.`,
	Args: cobra.NoArgs,
	RunE: runUpdate,
}

func init() {
	rootCmd.AddCommand(updateCmd)
	updateCmd.Flags().BoolVar(&checkOnly, "check", false, "Only check for a newer version; do not install it")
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
	cur := currentVersion()
	client := update.Client{}
	rel, err := client.Latest(ctx)
	if err != nil {
		return err
	}
	if !update.IsNewer(cur, rel.Tag) {
		fmt.Fprintf(cmd.OutOrStdout(), "vigil %s is up to date (latest release: %s)\n", cur, rel.Tag)
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "New version available: %s (you have %s)\n", rel.Tag, cur)
	if checkOnly {
		fmt.Fprintln(cmd.OutOrStdout(), "Run `vigil update` to install it.")
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate vigil binary: %w", err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return fmt.Errorf("locate vigil binary: %w", err)
	}
	data, err := client.Download(ctx, rel)
	if err != nil {
		return err
	}
	if err := update.Replace(exe, data); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Updated %s to %s\n", exe, rel.Tag)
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
	result := make(chan string, 1)
	go func() {
		result <- update.NewNotice(filepath.Join(home, ".vigil"), cur).Check(context.Background())
	}()
	return func() {
		select {
		case latest := <-result:
			if latest != "" {
				fmt.Fprintf(os.Stderr, "\nA new vigil release is available: %s (you have %s). Run `vigil update` to upgrade.\n",
					strings.TrimSpace(latest), cur)
			}
		default: // lookup still running: never make the user wait
		}
	}
}

func stderrIsTerminal() bool {
	info, err := os.Stderr.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
