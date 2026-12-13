package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/reporting"
	"github.com/TyrusRC/vigil/internal/scanner"
	"github.com/TyrusRC/vigil/internal/scanstore"
	"github.com/TyrusRC/vigil/internal/tools"
)

// seedScan stores one finished scan (one tool run, one finding, json+html
// reports) in a fresh database and returns the db path and scan ID.
func seedScan(t *testing.T, target string) (string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vigil.db")
	store, err := scanstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	id, err := store.BeginScan([]string{target})
	if err != nil {
		t.Fatal(err)
	}
	res := tools.NewToolResult("nuclei")
	res.RawOutput = "raw-nuclei-output"
	res.Success = true
	store.RecordToolRun(id, target, "nuclei", res)

	finding := core.NewFinding("SQL Injection", core.SeverityHigh)
	finding.URL = target + "/item"
	finding.Parameter = "id"
	scanResult := &scanner.ScanResult{Targets: []string{target}, Findings: core.Findings{finding}}
	if err := persistScan(store, id, reporting.NewReport(scanResult), scanResult.Findings); err != nil {
		t.Fatalf("persistScan: %v", err)
	}
	return path, id
}

func runHistory(t *testing.T, dbFile string, args ...string) (string, error) {
	t.Helper()
	dbPath = dbFile
	t.Cleanup(func() { dbPath = ""; historyFormat = "json"; historyRaw = false; historyLimit = defaultHistoryLimit })
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs(append([]string{"history"}, args...))
	err := rootCmd.Execute()
	rootCmd.SetArgs(nil)
	return out.String(), err
}

func TestHistoryList_ShowsScanAndFiltersByTarget(t *testing.T) {
	db, id := seedScan(t, "http://example.test")

	out, err := runHistory(t, db, "--db", db)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, shortID(id)) || !strings.Contains(out, "http://example.test") {
		t.Errorf("list missing scan: %s", out)
	}

	out, err = runHistory(t, db, "--db", db, "http://other.test")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "No scans recorded") {
		t.Errorf("filter should exclude scan: %s", out)
	}
}

func TestHistoryShow_PrintsFindingsAndToolRuns(t *testing.T) {
	db, id := seedScan(t, "http://example.test")
	out, err := runHistory(t, db, "show", shortID(id), "--db", db, "--raw")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SQL Injection", "[id]", "nuclei", "raw-nuclei-output"} {
		if !strings.Contains(out, want) {
			t.Errorf("show output missing %q:\n%s", want, out)
		}
	}
}

func TestHistoryReport_ReturnsStoredReportAndRejectsBadFormat(t *testing.T) {
	db, id := seedScan(t, "http://example.test")
	out, err := runHistory(t, db, "report", shortID(id), "--db", db, "--format", "json")
	if err != nil || !strings.Contains(out, `"SQL Injection"`) {
		t.Fatalf("json report: err=%v out=%.200s", err, out)
	}
	if _, err := runHistory(t, db, "report", shortID(id), "--db", db, "--format", "sarif"); err == nil {
		t.Error("unstored format must be rejected")
	}
}

func TestHistoryDelete_RemovesScan(t *testing.T) {
	db, id := seedScan(t, "http://example.test")
	if _, err := runHistory(t, db, "delete", shortID(id), "--db", db); err != nil {
		t.Fatal(err)
	}
	out, _ := runHistory(t, db, "--db", db)
	if !strings.Contains(out, "No scans recorded") {
		t.Errorf("scan still listed: %s", out)
	}
	if _, err := runHistory(t, db, "show", shortID(id), "--db", db); err == nil {
		t.Error("show of deleted scan must fail")
	}
}

func TestNewScanDir(t *testing.T) {
	given := t.TempDir()
	if dir, isTemp, err := newScanDir(given); err != nil || isTemp || dir != given {
		t.Errorf("explicit dir: %q %v %v", dir, isTemp, err)
	}
	dir, isTemp, err := newScanDir("")
	if err != nil || !isTemp {
		t.Fatalf("auto dir: %q %v %v", dir, isTemp, err)
	}
	defer os.RemoveAll(dir)
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Errorf("temp dir not created: %v", err)
	}
}

func TestCSVSafe(t *testing.T) {
	cases := map[string]string{"=1+1": "'=1+1", "+cmd": "'+cmd", "@x": "'@x", "-5": "'-5", "plain": "plain", "": ""}
	for in, want := range cases {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
}
