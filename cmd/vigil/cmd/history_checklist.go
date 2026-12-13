package cmd

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/TyrusRC/vigil/internal/checklist"
)

var (
	checklistDir     string
	checklistDomains []string
	checklistFormat  string
)

var historyChecklistCmd = &cobra.Command{
	Use:   "checklist <scan-id>",
	Short: "Map a stored scan onto the security standards checklist (CSV or JSON)",
	Long: `Fill the status column of the security standards checklist from a stored scan.

Each test becomes Fail (a finding shares its WSTG id, or failing that its CWE id),
No finding (an Automated test that the scan did not flag) or Manual (a test a
scanner cannot decide). "No finding" means vigil reported nothing, not that the
check ran and passed: confirm in the scan's coverage summary.

Get the checklist with:
  git clone https://github.com/TyrusRC/security-industry-standards-checklist`,
	Args: cobra.ExactArgs(1),
	RunE: runHistoryChecklist,
}

func init() {
	historyCmd.AddCommand(historyChecklistCmd)
	historyChecklistCmd.Flags().StringVar(&checklistDir, "dir", "", "Path to a security-industry-standards-checklist checkout (required)")
	historyChecklistCmd.Flags().StringSliceVar(&checklistDomains, "domain", []string{"web", "api"}, "Checklist domains to include: web, api")
	historyChecklistCmd.Flags().StringVar(&checklistFormat, "format", "csv", "Output format: csv or json")
	_ = historyChecklistCmd.MarkFlagRequired("dir")
}

func runHistoryChecklist(cmd *cobra.Command, args []string) error {
	if checklistFormat != "csv" && checklistFormat != "json" {
		return fmt.Errorf("unsupported --format %q (want csv or json)", checklistFormat)
	}
	tests, err := checklist.Load(checklistDir, checklistDomains)
	if err != nil {
		return err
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
	findings, err := store.FindingsFull(id)
	if err != nil {
		return err
	}

	results := checklist.Evaluate(tests, findings)
	if err := writeChecklist(cmd.OutOrStdout(), results, checklistFormat); err != nil {
		return err
	}
	counts := checklist.Summary(results)
	fmt.Fprintf(cmd.ErrOrStderr(), "[*] %d tests: %d Fail, %d No finding, %d Manual\n",
		len(results), counts[checklist.StatusFail], counts[checklist.StatusNoFinding], counts[checklist.StatusManual])
	return nil
}

func writeChecklist(w io.Writer, results []checklist.Result, format string) error {
	if format == "json" {
		type row struct {
			ID       string   `json:"id"`
			Title    string   `json:"title"`
			Severity string   `json:"severity"`
			Status   string   `json:"status"`
			Basis    string   `json:"basis,omitempty"`
			Findings []string `json:"findings,omitempty"`
			Count    int      `json:"finding_count"`
		}
		rows := make([]row, 0, len(results))
		for _, r := range results {
			rows = append(rows, row{r.Test.ID, r.Test.Title, r.Test.Severity, r.Status, r.Basis, r.Findings, r.Count})
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"ID", "Title", "Severity", "Status", "Matched on", "Finding types", "Findings"}); err != nil {
		return err
	}
	for _, r := range results {
		rec := []string{r.Test.ID, r.Test.Title, r.Test.Severity, r.Status, r.Basis, strings.Join(r.Findings, "; "), fmt.Sprint(r.Count)}
		for i, cell := range rec {
			rec[i] = csvSafe(cell)
		}
		if err := cw.Write(rec); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// csvSafe neutralises spreadsheet formula injection: a cell starting with = + -
// or @ is prefixed so it is read as text.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@", rune(s[0])) {
		return "'" + s
	}
	return s
}
