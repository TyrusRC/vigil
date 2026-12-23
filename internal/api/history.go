package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/TyrusRC/vigil/internal/analysis"
	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/scanner"
)

// loadHistory imports finished scans from the durable database as completed
// jobs, so the console shows the same history as `vigil history`. Scans already
// present (from a --state-file) are left alone. A load failure is non-fatal.
func (s *Server) loadHistory() {
	if s.config.History == nil {
		return
	}
	scans, err := s.config.History.Recent(historyLoadLimit)
	if err != nil {
		logWarn("scan history: %v", err)
		return
	}
	// Recent is newest-first but the store lists oldest-first, so import in
	// reverse to keep creation order.
	for i := len(scans) - 1; i >= 0; i-- {
		s.store.importCompleted(scans[i])
	}
}

// saveHistory persists a finished scan. Best-effort: a storage failure must not
// fail the scan the operator just ran.
func (s *Server) saveHistory(id, target string, result *scanner.ScanResult) {
	if s.config.History == nil || result == nil {
		return
	}
	job, ok := s.store.Get(id)
	if !ok {
		return
	}
	err := s.config.History.Save(HistoricalScan{
		ID:         id,
		Targets:    []string{target},
		StartedAt:  job.CreatedAt,
		FinishedAt: time.Now(),
		Findings:   result.Findings,
	})
	if err != nil {
		logWarn("scan %s: save to history: %v", id, err)
	}
}

// importCompleted adds a durable scan as a completed job unless one with the
// same ID exists.
func (s *Store) importCompleted(h HistoricalScan) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.jobs[h.ID]; exists {
		return
	}
	result := &scanner.ScanResult{
		Targets:   h.Targets,
		Findings:  h.Findings,
		StartTime: h.StartedAt,
		EndTime:   h.FinishedAt,
		Duration:  h.FinishedAt.Sub(h.StartedAt),
		// The database does not record whether every check ran.
		StopReason: scanner.StopUnknown,
	}
	summary := result.Summary()
	s.jobs[h.ID] = &ScanJob{
		ID:        h.ID,
		Target:    strings.Join(h.Targets, ", "),
		Status:    StatusCompleted,
		Summary:   &summary,
		CreatedAt: h.StartedAt,
		UpdatedAt: h.FinishedAt,
		result:    result,
	}
	s.order = append(s.order, h.ID)
}

// FindingView is a finding together with its derived Insight. The embedded
// finding's fields stay at the top level of the JSON, so existing clients keep
// working and new ones read "insight".
type FindingView struct {
	*core.Finding
	Insight analysis.Insight `json:"insight"`
}

func (s *Server) handleAttackMap(w http.ResponseWriter, r *http.Request) {
	findings, err := s.Findings(r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, analysis.BuildAttackMap(findings))
}

func (s *Server) handleThreatModel(w http.ResponseWriter, r *http.Request) {
	findings, err := s.Findings(r.PathValue("id"))
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, analysis.BuildThreatModel(findings))
}
