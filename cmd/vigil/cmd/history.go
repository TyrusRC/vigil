package cmd

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/vigil/internal/scanstore"
)

const (
	shortIDLength       = 8
	defaultHistoryLimit = 20
	historyTimeLayout   = "2006-01-02 15:04"
)

var (
	historyLimit  int
	historyFormat string
	historyRaw    bool
)

var historyCmd = &cobra.Command{
	Use:   "history [target]",
	Short: "List past scans stored in the scan database",
	Long: `List scans recorded in the shared scan database (~/.vigil/vigil.db),
newest first. Pass a target URL to show only scans that included it.`,
	Args: cobra.MaximumNArgs(1),
	RunE: runHistoryList,
}

var historyShowCmd = &cobra.Command{
	Use:   "show <scan-id>",
	Short: "Show a stored scan's findings and tool runs",
	Args:  cobra.ExactArgs(1),
	RunE:  runHistoryShow,
}

var historyReportCmd = &cobra.Command{
	Use:   "report <scan-id>",
	Short: "Print a stored report (json or html) to stdout",
	Args:  cobra.ExactArgs(1),
	RunE:  runHistoryReport,
}

var historyDeleteCmd = &cobra.Command{
	Use:   "delete <scan-id>",
	Short: "Delete a stored scan with its findings, tool runs and reports",
	Args:  cobra.ExactArgs(1),
	RunE:  runHistoryDelete,
}

func init() {
	rootCmd.AddCommand(historyCmd)
	historyCmd.AddCommand(historyShowCmd, historyReportCmd, historyDeleteCmd)

	historyCmd.PersistentFlags().StringVar(&dbPath, "db", "", "Scan database path (default ~/.vigil/vigil.db)")
	historyCmd.Flags().IntVar(&historyLimit, "limit", defaultHistoryLimit, "Maximum scans to list (0 = all)")
	historyShowCmd.Flags().BoolVar(&historyRaw, "raw", false, "Also print each tool run's raw output")
	historyReportCmd.Flags().StringVar(&historyFormat, "format", "json", "Stored report format: json or html")
}

func shortID(id string) string {
	if len(id) > shortIDLength {
		return id[:shortIDLength]
	}
	return id
}

// openHistoryStore opens the database for reading history. Unlike a scan, a
// missing or unopenable database is an error: there is nothing to show.
func openHistoryStore() (*scanstore.Store, error) {
	path := dbPath
	if path == "" {
		path = scanstore.DefaultPath()
	}
	store, err := scanstore.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open scan database %s: %w", path, err)
	}
	return store, nil
}

// resolveScanArg turns a user-supplied ID or prefix into a full scan ID with a
// readable error.
func resolveScanArg(store *scanstore.Store, arg string) (string, error) {
	id, err := store.ResolveID(arg)
	switch {
	case errors.Is(err, scanstore.ErrNotFound):
		return "", fmt.Errorf("no scan matches %q (see `vigil history`)", arg)
	case errors.Is(err, scanstore.ErrAmbiguous):
		return "", fmt.Errorf("%q matches several scans; use a longer id prefix", arg)
	case err != nil:
		return "", err
	}
	return id, nil
}

func runHistoryList(cmd *cobra.Command, args []string) error {
	store, err := openHistoryStore()
	if err != nil {
		return err
	}
	defer store.Close()

	target := ""
	if len(args) == 1 {
		target = args[0]
	}
	scans, err := store.ListScans(target, historyLimit)
	if err != nil {
		return err
	}
	if len(scans) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "No scans recorded.")
		return nil
	}
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTARTED\tSTATUS\tFINDINGS\tEXT. TOOLS\tTARGETS")
	for _, sc := range scans {
		status := "interrupted"
		if !sc.FinishedAt.IsZero() {
			status = "done"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%s\n", shortID(sc.ID),
			sc.StartedAt.Format(historyTimeLayout), status, sc.FindingCount, sc.ToolRuns,
			strings.Join(sc.Targets, ", "))
	}
	return tw.Flush()
}

func runHistoryShow(cmd *cobra.Command, args []string) error {
	store, err := openHistoryStore()
	if err != nil {
		return err
	}
	defer store.Close()

	id, err := resolveScanArg(store, args[0])
	if err != nil {
		return err
	}
	scan, err := store.Scan(id)
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Scan %s\n  started:  %s\n  targets:  %s\n", scan.ID,
		scan.StartedAt.Format(historyTimeLayout), strings.Join(scan.Targets, ", "))
	if !scan.FinishedAt.IsZero() {
		fmt.Fprintf(out, "  duration: %s\n", scan.FinishedAt.Sub(scan.StartedAt).Round(time.Second))
	}

	findings, err := store.Findings(id)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\nFindings (%d)\n", len(findings))
	for _, f := range findings {
		param := ""
		if f.Parameter != "" {
			param = " [" + f.Parameter + "]"
		}
		fmt.Fprintf(out, "  %-8s %s  %s%s\n", f.Severity, f.Type, f.URL, param)
	}

	runs, err := store.ToolRuns(id)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "\nExternal tool runs (%d; the built-in scanner is not listed here)\n", len(runs))
	for _, r := range runs {
		fmt.Fprintf(out, "  %-12s ok=%-5t findings=%d %s  %s\n", r.Tool, r.Success, r.Findings,
			r.Duration.Round(time.Millisecond), r.Target)
		for _, e := range r.Errors {
			fmt.Fprintf(out, "      error: %s\n", e)
		}
		if historyRaw && r.Raw != "" {
			writeIndented(out, r.Raw)
		}
	}
	return nil
}

func writeIndented(w io.Writer, text string) {
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		fmt.Fprintf(w, "      | %s\n", line)
	}
}

func runHistoryReport(cmd *cobra.Command, args []string) error {
	format := strings.ToLower(historyFormat)
	if !slices.Contains(storedReportFormats, format) {
		return fmt.Errorf("unsupported stored report format %q (stored: %s)", historyFormat, strings.Join(storedReportFormats, ", "))
	}
	store, err := openHistoryStore()
	if err != nil {
		return err
	}
	defer store.Close()

	id, err := resolveScanArg(store, args[0])
	if err != nil {
		return err
	}
	content, err := store.Report(id, format)
	if errors.Is(err, scanstore.ErrNotFound) {
		return fmt.Errorf("scan %s has no stored %s report (it may have been interrupted)", shortID(id), format)
	}
	if err != nil {
		return err
	}
	_, err = cmd.OutOrStdout().Write(content)
	return err
}

func runHistoryDelete(cmd *cobra.Command, args []string) error {
	store, err := openHistoryStore()
	if err != nil {
		return err
	}
	defer store.Close()

	id, err := resolveScanArg(store, args[0])
	if err != nil {
		return err
	}
	if _, err := store.DeleteScan(id); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Deleted scan %s\n", shortID(id))
	return nil
}
