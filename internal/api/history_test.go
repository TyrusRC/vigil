package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/scanner"
)

type fakeHistory struct {
	past  []HistoricalScan
	saved []HistoricalScan
}

func (f *fakeHistory) Recent(int) ([]HistoricalScan, error) { return f.past, nil }
func (f *fakeHistory) Save(s HistoricalScan) error          { f.saved = append(f.saved, s); return nil }

type okRunner struct{}

func (okRunner) Run(context.Context, ScanRequest) (*scanner.ScanResult, error) {
	f := core.NewFinding("XSS", core.SeverityHigh).At("https://x.test/", "q")
	return &scanner.ScanResult{Findings: core.Findings{f}}, nil
}

func TestHistory_LoadedAsCompletedJobsOldestFirst(t *testing.T) {
	now := time.Now()
	h := &fakeHistory{past: []HistoricalScan{ // newest first, as the DB returns
		{ID: "new", Targets: []string{"https://b.test"}, StartedAt: now, FinishedAt: now,
			Findings: core.Findings{core.NewFinding("XSS", core.SeverityHigh).At("https://b.test/", "q")}},
		{ID: "old", Targets: []string{"https://a.test"}, StartedAt: now.Add(-time.Hour), FinishedAt: now.Add(-time.Hour)},
	}}
	s := NewServerWithStore(okRunner{}, NewStore(), ServerConfig{History: h})

	jobs := s.store.List()
	if len(jobs) != 2 || jobs[0].ID != "old" || jobs[1].ID != "new" {
		t.Fatalf("jobs = %+v, want old then new", jobs)
	}
	got, err := s.Findings("new")
	if err != nil || len(got) != 1 {
		t.Fatalf("findings = %v err=%v", got, err)
	}
	if jobs[1].Status != StatusCompleted || jobs[1].Summary == nil || jobs[1].Summary.High != 1 {
		t.Errorf("imported job = %+v", jobs[1])
	}
}

func TestHistory_SavesFinishedScan(t *testing.T) {
	h := &fakeHistory{}
	s := NewServerWithStore(okRunner{}, NewStore(), ServerConfig{History: h, AllowPrivateTargets: true})
	job, err := s.StartScan(context.Background(), ScanRequest{Target: "https://x.test"})
	if err != nil {
		t.Fatal(err)
	}
	s.WaitIdle()
	if len(h.saved) != 1 || h.saved[0].ID != job.ID || len(h.saved[0].Findings) != 1 {
		t.Fatalf("saved = %+v", h.saved)
	}
}

func TestAnalysisEndpoints(t *testing.T) {
	now := time.Now()
	f := core.NewFinding("SQL Injection", core.SeverityCritical).At("https://x.test/a?id=1", "id")
	f.Confidence = core.ConfidenceConfirmed
	h := &fakeHistory{past: []HistoricalScan{{ID: "s1", Targets: []string{"https://x.test"}, StartedAt: now, FinishedAt: now, Findings: core.Findings{f}}}}
	srv := NewServerWithStore(okRunner{}, NewStore(), ServerConfig{History: h})

	get := func(path string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 200 {
			t.Fatalf("%s -> %d %s", path, rec.Code, rec.Body)
		}
		var out any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if arr, ok := out.([]any); ok {
			return arr[0].(map[string]any)
		}
		return out.(map[string]any)
	}

	first := get("/api/scans/s1/findings")
	in, ok := first["insight"].(map[string]any)
	if !ok || in["priority"] != "fix-now" || first["parameter"] != "id" {
		t.Fatalf("finding view = %+v (raw fields must stay top-level, insight added)", first)
	}
	if m := get("/api/scans/s1/attack-map"); m["nodes"] == nil || m["paths"] == nil {
		t.Errorf("attack map = %+v", m)
	}
	if tm := get("/api/scans/s1/threat-model"); tm["stride"] == nil || tm["threats"] == nil {
		t.Errorf("threat model = %+v", tm)
	}
}
