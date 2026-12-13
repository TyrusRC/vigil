package scanstore

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/tools"
)

func openTemp(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "vigil.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

func mustBegin(t *testing.T, s *Store, targets ...string) string {
	t.Helper()
	id, err := s.BeginScan(targets)
	if err != nil {
		t.Fatalf("BeginScan: %v", err)
	}
	return id
}

func sampleFinding(typ, url, param string, sev core.Severity) *core.Finding {
	f := core.NewFinding(typ, sev)
	f.URL = url
	f.Parameter = param
	return f
}

func TestRecordToolRun_StoresMetadata(t *testing.T) {
	s := openTemp(t)
	id := mustBegin(t, s, "http://t")

	res := tools.NewToolResult("sqlmap")
	res.RawOutput = "injection point found"
	res.Success = true
	res.ExecutionTime = 1500 * time.Millisecond
	res.Errors = []string{"warn"}
	res.AddFinding(sampleFinding("SQL Injection", "http://t/item", "id", core.SeverityHigh))
	s.RecordToolRun(id, "http://t/item", "sqlmap", res)

	runs, err := s.ToolRuns(id)
	if err != nil || len(runs) != 1 {
		t.Fatalf("ToolRuns = %v, %v", runs, err)
	}
	r := runs[0]
	if r.Tool != "sqlmap" || r.Target != "http://t/item" || r.Duration != 1500*time.Millisecond ||
		!r.Success || r.Findings != 1 || r.Raw != res.RawOutput || len(r.Errors) != 1 {
		t.Errorf("stored run wrong: %+v", r)
	}
}

func TestRecordToolRun_SkipsEmptyRun(t *testing.T) {
	s := openTemp(t)
	id := mustBegin(t, s, "http://t")
	s.RecordToolRun(id, "http://t", "nikto", tools.NewToolResult("nikto"))
	if runs, _ := s.ToolRuns(id); len(runs) != 0 {
		t.Fatalf("empty run recorded: %+v", runs)
	}
}

func TestRecordToolRun_ErrorsOnlyRunIsRecorded(t *testing.T) {
	s := openTemp(t)
	id := mustBegin(t, s, "http://t")
	res := tools.NewToolResult("nikto")
	res.Errors = []string{"connect failed"}
	s.RecordToolRun(id, "http://t", "nikto", res)
	if runs, _ := s.ToolRuns(id); len(runs) != 1 {
		t.Fatalf("want 1 run, got %d", len(runs))
	}
}

func TestNilStoreIsInert(t *testing.T) {
	s, err := Open("")
	if err != nil || s != nil {
		t.Fatalf("Open(\"\") = %v, %v", s, err)
	}
	id, err := s.BeginScan([]string{"x"})
	if err != nil || id != "" {
		t.Fatalf("nil BeginScan = %q, %v", id, err)
	}
	res := tools.NewToolResult("t")
	res.RawOutput = "x"
	s.RecordToolRun(id, "x", "t", res)
	if err := s.FinishScan(id, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveReport(id, "json", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.DeleteScan(id); ok || err != nil {
		t.Fatalf("nil DeleteScan = %v, %v", ok, err)
	}
	s.Close()
}

func TestFinishScan_StoresFindingsAndCount(t *testing.T) {
	s := openTemp(t)
	id := mustBegin(t, s, "http://t")
	err := s.FinishScan(id, core.Findings{
		sampleFinding("XSS", "http://t/a", "q", core.SeverityMedium),
		nil,
		sampleFinding("SQL Injection", "http://t/b", "id", core.SeverityHigh),
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.Findings(id)
	if err != nil || len(rows) != 2 {
		t.Fatalf("Findings = %v, %v", rows, err)
	}
	if rows[1].Type != "SQL Injection" || rows[1].Parameter != "id" {
		t.Errorf("row wrong: %+v", rows[1])
	}
	scans, _ := s.ListScans("", 0)
	if len(scans) != 1 || scans[0].FindingCount != 2 || scans[0].FinishedAt.IsZero() {
		t.Errorf("scan summary wrong: %+v", scans)
	}
}

func TestListScans_FiltersByTargetNewestFirst(t *testing.T) {
	s := openTemp(t)
	a := mustBegin(t, s, "http://a")
	time.Sleep(2 * time.Millisecond)
	b := mustBegin(t, s, "http://b", "http://a")
	mustBegin(t, s, "http://c")

	got, err := s.ListScans("http://a", 0)
	if err != nil || len(got) != 2 {
		t.Fatalf("ListScans(a) = %v, %v", got, err)
	}
	if got[0].ID != b || got[1].ID != a {
		t.Errorf("want newest first [b a], got [%s %s]", got[0].ID, got[1].ID)
	}
	if limited, _ := s.ListScans("", 1); len(limited) != 1 {
		t.Errorf("limit ignored: %d", len(limited))
	}
}

func TestResolveID(t *testing.T) {
	s := openTemp(t)
	id := mustBegin(t, s, "http://t")

	if got, err := s.ResolveID(id[:8]); err != nil || got != id {
		t.Errorf("prefix resolve = %q, %v", got, err)
	}
	if _, err := s.ResolveID("zzzz"); !errors.Is(err, ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}
	if _, err := s.ResolveID("%"); !errors.Is(err, ErrNotFound) {
		t.Errorf("LIKE wildcard must be literal, got %v", err)
	}
	mustBegin(t, s, "http://t2")
	if _, err := s.ResolveID(""); !errors.Is(err, ErrNotFound) {
		t.Errorf("empty prefix: %v", err)
	}
}

func TestResolveID_Ambiguous(t *testing.T) {
	s := openTemp(t)
	for _, id := range []string{"abc111", "abc222"} {
		if _, err := s.db.Exec(`INSERT INTO scans (id, started_at, targets) VALUES (?, 0, '[]')`, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.ResolveID("abc"); !errors.Is(err, ErrAmbiguous) {
		t.Fatalf("want ErrAmbiguous, got %v", err)
	}
}

func TestReport_RoundTripAndReplace(t *testing.T) {
	s := openTemp(t)
	id := mustBegin(t, s, "http://t")
	if _, err := s.Report(id, "json"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing report: %v", err)
	}
	_ = s.SaveReport(id, "json", []byte("v1"))
	_ = s.SaveReport(id, "json", []byte("v2"))
	got, err := s.Report(id, "json")
	if err != nil || string(got) != "v2" {
		t.Fatalf("Report = %q, %v", got, err)
	}
}

func TestDeleteScan_CascadesToAllTables(t *testing.T) {
	s := openTemp(t)
	keep := mustBegin(t, s, "http://keep")
	drop := mustBegin(t, s, "http://drop")
	res := tools.NewToolResult("nuclei")
	res.RawOutput = "x"
	for _, id := range []string{keep, drop} {
		s.RecordToolRun(id, "http://t", "nuclei", res)
		_ = s.FinishScan(id, core.Findings{sampleFinding("XSS", "http://t", "q", core.SeverityLow)})
		_ = s.SaveReport(id, "json", []byte("{}"))
	}

	if ok, err := s.DeleteScan(drop); !ok || err != nil {
		t.Fatalf("DeleteScan = %v, %v", ok, err)
	}
	if ok, _ := s.DeleteScan(drop); ok {
		t.Error("second delete should report false")
	}
	for _, table := range []string{"tool_runs", "findings", "reports"} {
		var n int
		if err := s.db.QueryRow("SELECT COUNT(*) FROM "+table+" WHERE scan_id = ?", drop).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s rows left for deleted scan: %d (%v)", table, n, err)
		}
		if err := s.db.QueryRow("SELECT COUNT(*) FROM "+table+" WHERE scan_id = ?", keep).Scan(&n); err != nil || n != 1 {
			t.Errorf("%s rows for kept scan = %d (%v)", table, n, err)
		}
	}
}

func TestScansShareOneDatabaseFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vigil.db")
	for _, target := range []string{"http://a", "http://b"} {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		mustBegin(t, s, target)
		s.Close()
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if scans, _ := s.ListScans("", 0); len(scans) != 2 {
		t.Fatalf("want 2 scans persisted across opens, got %d", len(scans))
	}
}

func TestScan_ReturnsSummaryOrNotFound(t *testing.T) {
	s := openTemp(t)
	id := mustBegin(t, s, "http://t")
	got, err := s.Scan(id)
	if err != nil || got.ID != id || len(got.Targets) != 1 {
		t.Fatalf("Scan = %+v, %v", got, err)
	}
	if _, err := s.Scan("missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}
}

func TestRecordCompleted_And_FindingsFull(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "v.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	f := core.NewFinding("SQL Injection", core.SeverityHigh).At("https://x.test/a?id=1", "id")
	f.Evidence = "boom"
	started := time.Now().Add(-time.Minute)
	if err := store.RecordCompleted("web-1", []string{"https://x.test"}, started, core.Findings{f}); err != nil {
		t.Fatal(err)
	}
	info, err := store.Scan("web-1")
	if err != nil || info.FinishedAt.IsZero() || info.FindingCount != 1 {
		t.Fatalf("scan = %+v err=%v", info, err)
	}
	full, err := store.FindingsFull("web-1")
	if err != nil || len(full) != 1 || full[0].Evidence != "boom" || full[0].Parameter != "id" {
		t.Fatalf("full findings = %+v err=%v", full, err)
	}
	if err := store.RecordCompleted("web-1", nil, started, nil); err == nil {
		t.Error("duplicate ID must fail")
	}
}
