package cmd

import (
	"github.com/TyrusRC/vigil/internal/api"
	"github.com/TyrusRC/vigil/internal/scanstore"
)

// scanHistory adapts the shared SQLite scan database to api.History, so the web
// console shows the same scans as `vigil history` and scans run from the
// console land in the same database.
type scanHistory struct {
	store *scanstore.Store
}

func (h scanHistory) Recent(limit int) ([]api.HistoricalScan, error) {
	infos, err := h.store.ListScans("", limit)
	if err != nil {
		return nil, err
	}
	out := make([]api.HistoricalScan, 0, len(infos))
	for _, info := range infos {
		if info.FinishedAt.IsZero() {
			continue // still running, or interrupted before it finished
		}
		findings, err := h.store.FindingsFull(info.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, api.HistoricalScan{
			ID:         info.ID,
			Targets:    info.Targets,
			StartedAt:  info.StartedAt,
			FinishedAt: info.FinishedAt,
			Findings:   findings,
		})
	}
	return out, nil
}

func (h scanHistory) Save(scan api.HistoricalScan) error {
	return h.store.RecordCompleted(scan.ID, scan.Targets, scan.StartedAt, scan.Findings)
}
