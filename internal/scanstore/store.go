package scanstore

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite" // pure-Go driver: keeps CGO_ENABLED=0 builds working

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/tools"
)

// ErrNotFound is returned when no scan matches an ID or ID prefix.
var ErrNotFound = errors.New("scan not found")

// ErrAmbiguous is returned when an ID prefix matches more than one scan.
var ErrAmbiguous = errors.New("scan id prefix is ambiguous")

const schema = `
CREATE TABLE IF NOT EXISTS scans (
	id            TEXT PRIMARY KEY,
	started_at    INTEGER NOT NULL,
	finished_at   INTEGER,
	targets       TEXT NOT NULL,
	finding_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at);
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
CREATE TABLE IF NOT EXISTS findings (
	id        INTEGER PRIMARY KEY AUTOINCREMENT,
	scan_id   TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
	type      TEXT NOT NULL,
	severity  TEXT NOT NULL,
	url       TEXT NOT NULL,
	parameter TEXT NOT NULL,
	data      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_lookup ON findings(url, type, parameter);
CREATE TABLE IF NOT EXISTS reports (
	scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
	format  TEXT NOT NULL,
	content BLOB NOT NULL,
	PRIMARY KEY (scan_id, format)
);
`

// DefaultPath returns the shared database location (~/.vigil/vigil.db).
func DefaultPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "vigil.db"
	}
	return filepath.Join(home, ".vigil", "vigil.db")
}

// Store is a handle on the shared scan database. The write methods
// (BeginScan, RecordToolRun, FinishScan, SaveReport) are safe on a nil *Store
// and do nothing, so callers can disable persistence by passing nil.
type Store struct {
	db *sql.DB
}

// Open opens (creating if needed) the database at path. An empty path returns
// a nil Store, which disables persistence.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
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
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("init scan store schema: %w", err)
	}
	// Raw tool output and findings can hold sensitive data: owner-only.
	_ = os.Chmod(path, 0o600)
	return &Store{db: db}, nil
}

// Close releases the database. Safe on a nil Store.
func (s *Store) Close() {
	if s == nil {
		return
	}
	_ = s.db.Close()
}

// BeginScan registers a new scan and returns its ID ("" for a nil Store).
func (s *Store) BeginScan(targets []string) (string, error) {
	if s == nil {
		return "", nil
	}
	id := uuid.NewString()
	if err := s.insertScan(id, targets, time.Now()); err != nil {
		return "", err
	}
	return id, nil
}

func (s *Store) insertScan(id string, targets []string, started time.Time) error {
	targetsJSON, err := json.Marshal(targets)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO scans (id, started_at, targets) VALUES (?, ?, ?)`,
		id, started.UnixMilli(), string(targetsJSON))
	return err
}

// RecordCompleted stores a scan that already finished elsewhere (e.g. one run
// from the web console) under the caller's ID, so every front end shares one
// history. It is a no-op on a nil Store and fails if the ID already exists.
func (s *Store) RecordCompleted(id string, targets []string, started time.Time, findings core.Findings) error {
	if s == nil {
		return nil
	}
	if err := s.insertScan(id, targets, started); err != nil {
		return err
	}
	return s.FinishScan(id, findings)
}

type toolRunFinding struct {
	Type      string `json:"type"`
	Severity  string `json:"severity"`
	URL       string `json:"url,omitempty"`
	Parameter string `json:"parameter,omitempty"`
}

// RecordToolRun stores one external-tool run: raw output alongside parsed
// metadata. It skips runs with nothing worth keeping (no output, findings or
// errors). Best-effort: a logging failure must never fail the scan.
func (s *Store) RecordToolRun(scanID, target, tool string, result *tools.ToolResult) {
	if s == nil || scanID == "" || result == nil {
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
			Type: f.Type, Severity: string(f.Severity), URL: f.URL, Parameter: f.Parameter,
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

	_, _ = s.db.Exec(
		`INSERT INTO tool_runs (scan_id, ts, tool, target, duration_ms, success, findings, summary, errors, raw)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		scanID, time.Now().UnixMilli(), tool, target,
		result.ExecutionTime.Milliseconds(), result.Success, len(result.Findings),
		string(summaryJSON), string(errorsJSON), result.RawOutput,
	)
}

// FinishScan stamps the scan as finished and stores its findings atomically.
func (s *Store) FinishScan(scanID string, findings core.Findings) error {
	if s == nil || scanID == "" {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.Prepare(`INSERT INTO findings (scan_id, type, severity, url, parameter, data) VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	stored := 0
	for _, f := range findings {
		if f == nil {
			continue
		}
		data, err := json.Marshal(f)
		if err != nil {
			return err
		}
		if _, err := stmt.Exec(scanID, f.Type, string(f.Severity), f.URL, f.Parameter, string(data)); err != nil {
			return err
		}
		stored++
	}
	if _, err := tx.Exec(`UPDATE scans SET finished_at = ?, finding_count = ? WHERE id = ?`,
		time.Now().UnixMilli(), stored, scanID); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveReport stores a rendered report (json, html, ...) for a scan, replacing
// any earlier one of the same format.
func (s *Store) SaveReport(scanID, format string, content []byte) error {
	if s == nil || scanID == "" {
		return nil
	}
	_, err := s.db.Exec(`INSERT OR REPLACE INTO reports (scan_id, format, content) VALUES (?, ?, ?)`,
		scanID, format, content)
	return err
}

// ScanInfo summarises one stored scan.
type ScanInfo struct {
	ID           string
	StartedAt    time.Time
	FinishedAt   time.Time // zero while the scan is unfinished or was interrupted
	Targets      []string
	FindingCount int
	ToolRuns     int
}

const scanSelect = `SELECT s.id, s.started_at, s.finished_at, s.targets, s.finding_count,
	(SELECT COUNT(*) FROM tool_runs t WHERE t.scan_id = s.id)
	FROM scans s`

// scanRow is satisfied by *sql.Row and *sql.Rows.
type scanRow interface{ Scan(dest ...any) error }

func scanInfoFrom(row scanRow) (ScanInfo, error) {
	var (
		info       ScanInfo
		started    int64
		finished   sql.NullInt64
		targetsRaw string
	)
	if err := row.Scan(&info.ID, &started, &finished, &targetsRaw, &info.FindingCount, &info.ToolRuns); err != nil {
		return ScanInfo{}, err
	}
	info.StartedAt = time.UnixMilli(started)
	if finished.Valid {
		info.FinishedAt = time.UnixMilli(finished.Int64)
	}
	if err := json.Unmarshal([]byte(targetsRaw), &info.Targets); err != nil {
		return ScanInfo{}, fmt.Errorf("scan %s: corrupt targets: %w", info.ID, err)
	}
	return info, nil
}

// Scan returns one scan's summary, or ErrNotFound.
func (s *Store) Scan(scanID string) (ScanInfo, error) {
	info, err := scanInfoFrom(s.db.QueryRow(scanSelect+` WHERE s.id = ?`, scanID))
	if errors.Is(err, sql.ErrNoRows) {
		return ScanInfo{}, ErrNotFound
	}
	return info, err
}

// ListScans returns scans newest first. A non-empty target keeps only scans
// that included it; limit <= 0 means no limit.
func (s *Store) ListScans(target string, limit int) ([]ScanInfo, error) {
	query := scanSelect
	var args []any
	if target != "" {
		query += ` WHERE EXISTS (SELECT 1 FROM json_each(s.targets) WHERE value = ?)`
		args = append(args, target)
	}
	query += ` ORDER BY s.started_at DESC`
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ScanInfo
	for rows.Next() {
		info, err := scanInfoFrom(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, info)
	}
	return out, rows.Err()
}

// ResolveID expands a full scan ID or a unique prefix to the full ID.
func (s *Store) ResolveID(prefix string) (string, error) {
	if prefix == "" {
		return "", ErrNotFound
	}
	// Escape LIKE wildcards so a prefix is matched literally.
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(prefix)
	rows, err := s.db.Query(`SELECT id FROM scans WHERE id LIKE ? ESCAPE '\' LIMIT 2`, escaped+"%")
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return "", err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	switch len(ids) {
	case 0:
		return "", ErrNotFound
	case 1:
		return ids[0], nil
	default:
		return "", ErrAmbiguous
	}
}

// FindingRow is the indexed view of one stored finding.
type FindingRow struct {
	Type, Severity, URL, Parameter string
}

// Findings returns the findings stored for a scan.
func (s *Store) Findings(scanID string) ([]FindingRow, error) {
	rows, err := s.db.Query(`SELECT type, severity, url, parameter FROM findings WHERE scan_id = ? ORDER BY id`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingRow
	for rows.Next() {
		var r FindingRow
		if err := rows.Scan(&r.Type, &r.Severity, &r.URL, &r.Parameter); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FindingsFull returns the complete findings of a scan (evidence, request and
// response, mappings), decoded from the stored JSON. Rows that no longer decode
// are skipped rather than failing the whole scan view.
func (s *Store) FindingsFull(scanID string) (core.Findings, error) {
	rows, err := s.db.Query(`SELECT data FROM findings WHERE scan_id = ? ORDER BY id`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := core.Findings{}
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var f core.Finding
		if err := json.Unmarshal([]byte(data), &f); err != nil {
			continue
		}
		out = append(out, &f)
	}
	return out, rows.Err()
}

// ToolRun is one stored external-tool run.
type ToolRun struct {
	Time     time.Time
	Tool     string
	Target   string
	Duration time.Duration
	Success  bool
	Findings int
	Errors   []string
	Raw      string
}

// ToolRuns returns the tool runs of a scan in execution order.
func (s *Store) ToolRuns(scanID string) ([]ToolRun, error) {
	rows, err := s.db.Query(`SELECT ts, tool, target, duration_ms, success, findings, errors, raw
		FROM tool_runs WHERE scan_id = ? ORDER BY id`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolRun
	for rows.Next() {
		var (
			r          ToolRun
			ts, millis int64
			errorsRaw  string
		)
		if err := rows.Scan(&ts, &r.Tool, &r.Target, &millis, &r.Success, &r.Findings, &errorsRaw, &r.Raw); err != nil {
			return nil, err
		}
		r.Time = time.UnixMilli(ts)
		r.Duration = time.Duration(millis) * time.Millisecond
		if err := json.Unmarshal([]byte(errorsRaw), &r.Errors); err != nil {
			return nil, fmt.Errorf("tool run %s: corrupt errors: %w", r.Tool, err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Report returns the stored report of the given format, or ErrNotFound.
func (s *Store) Report(scanID, format string) ([]byte, error) {
	var content []byte
	err := s.db.QueryRow(`SELECT content FROM reports WHERE scan_id = ? AND format = ?`, scanID, format).Scan(&content)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return content, err
}

// DeleteScan removes a scan with all its tool runs, findings and reports.
// It reports whether a scan was deleted. Safe on a nil Store.
func (s *Store) DeleteScan(scanID string) (bool, error) {
	if s == nil || scanID == "" {
		return false, nil
	}
	res, err := s.db.Exec(`DELETE FROM scans WHERE id = ?`, scanID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
