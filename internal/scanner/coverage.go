package scanner

import (
	"encoding/json"
	"os"
	"sort"
	"sync"
	"time"
)

// CoverageRecord logs one (param, detector) test outcome.
type CoverageRecord struct {
	URL       string        `json:"url"`
	Parameter string        `json:"parameter"`
	Location  string        `json:"location"` // body, query, header, cookie, path
	Detector  string        `json:"detector"` // sqli, xss, cmdi, etc.
	Status    string        `json:"status"`   // tested, skipped, error, timeout
	Findings  int           `json:"findings"`
	Duration  time.Duration `json:"duration_ns"`
}

// CoverageSummary aggregates coverage statistics.
type CoverageSummary struct {
	TotalParams   int            `json:"total_params"`
	TestedParams  int            `json:"tested_params"`
	SkippedParams int            `json:"skipped_params"`
	ErrorParams   int            `json:"error_params"`
	TotalRecords  int            `json:"total_records"`
	ByDetector    map[string]int `json:"by_detector"`
	ByLocation    map[string]int `json:"by_location"`
	ByStatus      map[string]int `json:"by_status"`
	FindingsCount int            `json:"findings_count"`
	DetectorsUsed []string       `json:"detectors_used"`
	UniqueParams  int            `json:"unique_params"`

	// DroppedParams were discovered but cut by the per-tier limit before any
	// test ran. PendingParams were scheduled but never reached (the scan ended
	// first). Both are "name (location)" strings, so a caller can re-run them.
	DroppedParams []string `json:"dropped_params,omitempty"`
	PendingParams []string `json:"pending_params,omitempty"`
}

// Coverage record statuses written by the scheduler (not by detectors).
const (
	StatusScheduled  = "scheduled"
	StatusDroppedCap = "dropped-cap"
)

// CoverageTracker records which (param, detector) pairs have been tested.
type CoverageTracker struct {
	mu      sync.RWMutex
	records []CoverageRecord
}

// NewCoverageTracker creates a new coverage tracker.
func NewCoverageTracker() *CoverageTracker {
	return &CoverageTracker{}
}

// Record adds a coverage record. Thread-safe.
func (ct *CoverageTracker) Record(r CoverageRecord) {
	ct.mu.Lock()
	ct.records = append(ct.records, r)
	ct.mu.Unlock()
}

// Records returns a copy of all records.
func (ct *CoverageTracker) Records() []CoverageRecord {
	ct.mu.RLock()
	defer ct.mu.RUnlock()
	out := make([]CoverageRecord, len(ct.records))
	copy(out, ct.records)
	return out
}

// Summary computes aggregate statistics from all records.
func (ct *CoverageTracker) Summary() CoverageSummary {
	ct.mu.RLock()
	defer ct.mu.RUnlock()

	s := CoverageSummary{
		TotalRecords: len(ct.records),
		ByDetector:   make(map[string]int),
		ByLocation:   make(map[string]int),
		ByStatus:     make(map[string]int),
	}

	paramSet := map[string]bool{}
	testedParams := map[string]bool{}
	skippedParams := map[string]bool{}
	errorParams := map[string]bool{}
	detectorSet := map[string]bool{}

	// Scheduling bookkeeping is keyed by name+location: a parameter tested on
	// any page counts as reached, since the same field repeats across pages.
	scheduled := map[string]bool{}
	dropped := map[string]bool{}
	reached := map[string]bool{}

	for _, r := range ct.records {
		nameKey := r.Parameter + " (" + r.Location + ")"
		switch r.Status {
		case StatusScheduled:
			scheduled[nameKey] = true
			continue
		case StatusDroppedCap:
			dropped[nameKey] = true
			continue
		default:
			reached[nameKey] = true
		}
		key := r.URL + "|" + r.Parameter + "|" + r.Location
		paramSet[key] = true
		s.ByStatus[r.Status]++
		s.FindingsCount += r.Findings

		switch r.Status {
		case "tested":
			testedParams[key] = true
			s.ByDetector[r.Detector]++
			s.ByLocation[r.Location]++
			detectorSet[r.Detector] = true
		case "skipped":
			if !testedParams[key] {
				skippedParams[key] = true
			}
		case "error", "timeout":
			errorParams[key] = true
		}
	}

	s.UniqueParams = len(paramSet)
	s.TotalParams = len(paramSet)
	s.TestedParams = len(testedParams)
	s.SkippedParams = len(skippedParams)
	s.ErrorParams = len(errorParams)
	for d := range detectorSet {
		s.DetectorsUsed = append(s.DetectorsUsed, d)
	}
	for k := range dropped {
		if !reached[k] {
			s.DroppedParams = append(s.DroppedParams, k)
		}
	}
	for k := range scheduled {
		if !reached[k] && !dropped[k] {
			s.PendingParams = append(s.PendingParams, k)
		}
	}
	sort.Strings(s.DroppedParams)
	sort.Strings(s.PendingParams)

	return s
}

// Untested lists the parameters scheduled for targetURL that no check reached or
// that a time limit cut off, as "name (location)".
func (ct *CoverageTracker) Untested(targetURL string) []string {
	ct.mu.RLock()
	defer ct.mu.RUnlock()
	scheduled := map[string]bool{}
	reached := map[string]bool{}
	cut := map[string]bool{}
	for _, r := range ct.records {
		name := r.Parameter + " (" + r.Location + ")"
		switch {
		case r.Status == StatusScheduled:
			if r.URL == targetURL {
				scheduled[name] = true
			}
		case r.Status == StatusDroppedCap:
		case r.Status == "timeout":
			cut[name] = true
		default:
			reached[name] = true
		}
	}
	var out []string
	for name := range scheduled {
		if cut[name] || !reached[name] {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// WriteJSON writes the full coverage data to a JSON file.
func (ct *CoverageTracker) WriteJSON(path string) error {
	ct.mu.RLock()
	defer ct.mu.RUnlock()

	data := struct {
		Summary CoverageSummary  `json:"summary"`
		Records []CoverageRecord `json:"records"`
	}{
		Summary: ct.Summary(),
		Records: ct.records,
	}

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(data)
}
