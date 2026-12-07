package scanner

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/tools"
)

func openTestLog(t *testing.T, path string) *toolLog {
	t.Helper()
	l, err := openToolLog(path, []string{"http://t"})
	if err != nil {
		t.Fatalf("openToolLog: %v", err)
	}
	t.Cleanup(l.Close)
	return l
}

func countRows(t *testing.T, path, table string) int {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestToolLog_RecordsRunWithMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vigil.db")
	l := openTestLog(t, path)

	res := tools.NewToolResult("sqlmap")
	res.RawOutput = "sqlmap identified the following injection point"
	res.Success = true
	res.ExecutionTime = 1500 * time.Millisecond
	f := core.NewFinding("SQL Injection", core.SeverityHigh)
	f.URL = "http://t/item"
	f.Parameter = "id"
	res.AddFinding(f)

	l.Record("http://t/item", "sqlmap", res)

	var tool, target, summary, raw string
	var duration int64
	var success bool
	var findings int
	err := l.db.QueryRow(`SELECT tool, target, duration_ms, success, findings, summary, raw FROM tool_runs`).
		Scan(&tool, &target, &duration, &success, &findings, &summary, &raw)
	if err != nil {
		t.Fatal(err)
	}
	if tool != "sqlmap" || target != "http://t/item" || duration != 1500 || !success || findings != 1 {
		t.Errorf("metadata wrong: %s %s %d %v %d", tool, target, duration, success, findings)
	}
	if raw != res.RawOutput {
		t.Errorf("raw = %q", raw)
	}
	if want := `[{"type":"SQL Injection","severity":"high","url":"http://t/item","parameter":"id"}]`; summary != want {
		t.Errorf("summary = %s", summary)
	}
}

func TestToolLog_ScansShareOneDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vigil.db")

	for _, tool := range []string{"nuclei", "nikto"} {
		l, err := openToolLog(path, []string{"http://t"})
		if err != nil {
			t.Fatal(err)
		}
		res := tools.NewToolResult(tool)
		res.RawOutput = "out"
		l.Record("http://t", tool, res)
		l.Close()
	}

	if n := countRows(t, path, "scans"); n != 2 {
		t.Errorf("want 2 scans in one DB, got %d", n)
	}
	if n := countRows(t, path, "tool_runs"); n != 2 {
		t.Errorf("want 2 tool runs, got %d", n)
	}
}

func TestToolLog_SkipsEmptyRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vigil.db")
	l := openTestLog(t, path)
	l.Record("http://t", "nikto", tools.NewToolResult("nikto"))
	if n := countRows(t, path, "tool_runs"); n != 0 {
		t.Fatalf("empty run should not be recorded, got %d rows", n)
	}
}

func TestToolLog_ErrorsOnlyRunIsRecorded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vigil.db")
	l := openTestLog(t, path)
	res := tools.NewToolResult("nikto")
	res.Errors = []string{"connect failed"}
	l.Record("http://t", "nikto", res)
	if n := countRows(t, path, "tool_runs"); n != 1 {
		t.Fatalf("want 1 row, got %d", n)
	}
}

func TestToolLog_EmptyPathDisablesAndNilIsSafe(t *testing.T) {
	l, err := openToolLog("", nil)
	if err != nil || l != nil {
		t.Fatalf("empty path: log=%v err=%v", l, err)
	}
	res := tools.NewToolResult("nikto")
	res.RawOutput = "x"
	l.Record("http://t", "nikto", res) // nil receiver must not panic
	l.Close()
}
