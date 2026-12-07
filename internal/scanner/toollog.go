package scanner

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite" // pure-Go driver: keeps CGO_ENABLED=0 builds working

	"github.com/TyrusRC/vigil/internal/tools"
)

// DefaultToolLogPath returns the shared database location (~/.vigil/vigil.db)
// used when no explicit path is given, so every scan lands in one file instead
// of one tools log per scan directory.
func DefaultToolLogPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "vigil.db"
	}
	return filepath.Join(home, ".vigil", "vigil.db")
}

const toolLogSchema = `
CREATE TABLE IF NOT EXISTS scans (
	id         TEXT PRIMARY KEY,
	started_at INTEGER NOT NULL,
	targets    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tool_runs (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	scan_id     TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
	ts          INTEGER NOT NULL,
	tool        TEXT NOT NULL,
	target      TEXT NOT NULL,
	duration_ms INTEGER NOT NULL,
	success     INTEGER NOT NULL,
	findings    INTEGER NOT NULL,
	summary     TEXT,
	errors      TEXT,
	raw         TEXT
);
CREATE INDEX IF NOT EXISTS idx_tool_runs_scan ON tool_runs(scan_id);
CREATE INDEX IF NOT EXISTS idx_tool_runs_target_tool ON tool_runs(target, tool, ts);
`

// toolLog records every external-tool run of one scan into the shared SQLite
// database. Raw output stays alongside parsed metadata so a later scan can
// query what earlier scans of the same target already tried and found.
// A nil *toolLog is valid and ignores every call.
type toolLog struct {
	db     *sql.DB
	scanID string
}

type toolRunFinding struct {
	Type      string `json:"type"`
	Severity  string `json:"severity"`
	URL       string `json:"url,omitempty"`
	Parameter string `json:"parameter,omitempty"`
}

// openToolLog opens (creating if needed) the database at path and registers a
// new scan row. An empty path disables logging and returns nil.
func openToolLog(path string, targets []string) (*toolLog, error) {
	if path == "" {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	// WAL + busy_timeout: several scans (or tool goroutines) write one file.
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// A single connection serializes writes inside this process.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(toolLogSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("init tool log schema: %w", err)
	}
	targetsJSON, err := json.Marshal(targets)
	if err != nil {
		db.Close()
		return nil, err
	}
	scanID := uuid.NewString()
	if _, err := db.Exec(`INSERT INTO scans (id, started_at, targets) VALUES (?, ?, ?)`,
		scanID, time.Now().UnixMilli(), string(targetsJSON)); err != nil {
		db.Close()
		return nil, err
	}
	return &toolLog{db: db, scanID: scanID}, nil
}

// Record stores one tool run. It is a no-op for a nil log, a nil result, or a
// run with nothing worth keeping (no output, no findings, no errors). Errors
// are best-effort: a logging failure must never fail the scan.
func (l *toolLog) Record(target, tool string, result *tools.ToolResult) {
	if l == nil || result == nil {
		return
	}
	if result.RawOutput == "" && len(result.Findings) == 0 && len(result.Errors) == 0 {
		return
	}

	summary := make([]toolRunFinding, 0, len(result.Findings))
	for _, f := range result.Findings {
		if f == nil {
			continue
		}
		summary = append(summary, toolRunFinding{
			Type:      f.Type,
			Severity:  string(f.Severity),
			URL:       f.URL,
			Parameter: f.Parameter,
		})
	}
	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return
	}
	errorsJSON, err := json.Marshal(result.Errors)
	if err != nil {
		return
	}

	_, _ = l.db.Exec(
		`INSERT INTO tool_runs (scan_id, ts, tool, target, duration_ms, success, findings, summary, errors, raw)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		l.scanID, time.Now().UnixMilli(), tool, target,
		result.ExecutionTime.Milliseconds(), result.Success, len(result.Findings),
		string(summaryJSON), string(errorsJSON), result.RawOutput,
	)
}

// Close releases the database. Safe on a nil log.
func (l *toolLog) Close() {
	if l == nil {
		return
	}
	_ = l.db.Close()
}
