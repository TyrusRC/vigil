package cmd

import (
	"bytes"
	"fmt"
	"os"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/redact"
	"github.com/TyrusRC/vigil/internal/reporting"
	"github.com/TyrusRC/vigil/internal/scanstore"
)

// storedReportFormats are rendered and kept in the scan database for every
// scan, so `vigil history report` can reproduce them without any files on disk.
var storedReportFormats = []string{"json", "html"}

// openScanStore opens the shared scan database. Persistence is best-effort: if
// the database cannot be opened the scan still runs, with a warning, and the
// returned nil store disables recording.
func openScanStore(path string) *scanstore.Store {
	if path == "" {
		path = scanstore.DefaultPath()
	}
	store, err := scanstore.Open(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] scan history disabled: %v\n", err)
		return nil
	}
	return store
}

// storedTargets returns the targets as they may be kept: without a login in the
// URL unless --no-redact is set.
func storedTargets(targets []string) []string {
	if noRedact {
		return targets
	}
	r := redact.New(nil).URLs(targets...)
	out := make([]string, len(targets))
	for i, t := range targets {
		out[i] = r.Text(t)
	}
	return out
}

// beginScan opens the scan database and registers this scan in it. On any
// failure it warns and returns a nil store with an empty ID, which turns
// persistence off without failing the scan.
func beginScan(path string, targets []string) (*scanstore.Store, string) {
	store := openScanStore(path)
	scanID, err := store.BeginScan(storedTargets(targets))
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] scan history disabled: %v\n", err)
		store.Close()
		return nil, ""
	}
	return store, scanID
}

// newScanDir picks the directory for a scan's native tool output files. It is
// --output-dir when given; otherwise a private temp dir (isTemp=true) that the
// caller removes after the scan, so scans no longer leave per-scan directories
// behind — results live in the scan database.
func newScanDir(outputDir string) (dir string, isTemp bool, err error) {
	if outputDir != "" {
		return outputDir, false, nil
	}
	dir, err = os.MkdirTemp("", "vigil-scan-")
	return dir, true, err
}

// persistScan stores the finished scan's findings and rendered reports.
func persistScan(store *scanstore.Store, scanID string, report *reporting.Report, findings core.Findings) error {
	if store == nil || scanID == "" {
		return nil
	}
	if err := store.FinishScan(scanID, findings); err != nil {
		return fmt.Errorf("store findings: %w", err)
	}
	for _, format := range storedReportFormats {
		var buf bytes.Buffer
		if err := renderReport(report, format, &buf); err != nil {
			return fmt.Errorf("render %s report: %w", format, err)
		}
		if err := store.SaveReport(scanID, format, buf.Bytes()); err != nil {
			return fmt.Errorf("store %s report: %w", format, err)
		}
	}
	return nil
}
