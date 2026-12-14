package scanner

import (
	"context"
	"testing"
	"time"

	"github.com/TyrusRC/vigil/internal/core"
)

func params(n int, prefix string) []core.Parameter {
	out := make([]core.Parameter, n)
	for i := range out {
		out[i] = core.Parameter{Name: prefix + string(rune('a'+i%26)) + string(rune('a'+i/26)), Location: "query"}
	}
	return out
}

func TestCapTierKeepsHeadAndReportsRest(t *testing.T) {
	kept, dropped := capTier(params(10, "p"), 4, nil)
	if len(kept) != 4 || len(dropped) != 6 {
		t.Fatalf("kept=%d dropped=%d, want 4 and 6", len(kept), len(dropped))
	}
	kept, dropped = capTier(params(3, "q"), 4, dropped)
	if len(kept) != 3 || len(dropped) != 6 {
		t.Fatalf("under the limit must change nothing: kept=%d dropped=%d", len(kept), len(dropped))
	}
}

func TestCoverageSummaryReportsDroppedAndPending(t *testing.T) {
	ct := NewCoverageTracker()
	rec := func(name, status string) {
		ct.Record(CoverageRecord{URL: "http://x/", Parameter: name, Location: "query", Detector: "all", Status: status})
	}
	rec("id", StatusScheduled)
	rec("id", "tested")          // reached
	rec("page", StatusScheduled) // never reached
	rec("junk", StatusDroppedCap)

	sum := ct.Summary()
	if len(sum.PendingParams) != 1 || sum.PendingParams[0] != "page (query)" {
		t.Errorf("pending = %v, want [page (query)]", sum.PendingParams)
	}
	if len(sum.DroppedParams) != 1 || sum.DroppedParams[0] != "junk (query)" {
		t.Errorf("dropped = %v, want [junk (query)]", sum.DroppedParams)
	}
	if sum.TestedParams != 1 {
		t.Errorf("tested = %d, want 1", sum.TestedParams)
	}
}

func TestPageParamIsFileClass(t *testing.T) {
	p := core.Parameter{Name: "page", Location: "query"}
	p.Classify()
	if p.Classification != core.ParamClassFile {
		t.Errorf("page classified as %q, want file (LFI candidate)", p.Classification)
	}
}

func TestParameterPhaseContextTakesAShareOfTheDeadline(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	ctx, cancelPhase := parameterPhaseContext(parent)
	defer cancelPhase()

	phaseDeadline, _ := ctx.Deadline()
	parentDeadline, _ := parent.Deadline()
	if !phaseDeadline.Before(parentDeadline) {
		t.Fatal("parameter phase must end before the scan deadline")
	}
	if left := time.Until(phaseDeadline); left < 55*time.Second || left > 61*time.Second {
		t.Errorf("phase budget = %v, want about 60s of 100s", left)
	}

	// No deadline: nothing to share.
	bg, cancelBG := parameterPhaseContext(context.Background())
	defer cancelBG()
	if _, ok := bg.Deadline(); ok {
		t.Error("context without a deadline must stay unbounded")
	}
}

func TestUnscheduledParamsSkipsRepeatsAcrossTargets(t *testing.T) {
	s := &InternalScanner{}
	shared := []core.Parameter{
		{Name: "id", Location: "query", SourceURL: "http://x/sqli/"},
		{Name: "id", Location: "query", SourceURL: "http://x/other/"}, // same name, different endpoint
	}
	if got := s.unscheduledParams("http://x/a", "GET", shared); len(got) != 2 {
		t.Fatalf("first target should schedule both endpoints, got %d", len(got))
	}
	// A second crawled target sees the same discovered set.
	if got := s.unscheduledParams("http://x/b", "GET", shared); len(got) != 0 {
		t.Fatalf("second target re-scheduled %d already-queued params", len(got))
	}
	fresh := []core.Parameter{{Name: "q", Location: "query", SourceURL: "http://x/search/"}}
	if got := s.unscheduledParams("http://x/b", "GET", fresh); len(got) != 1 {
		t.Fatalf("new parameter must still be scheduled, got %d", len(got))
	}
}

func TestResetScheduledParamsAllowsANewRun(t *testing.T) {
	s := &InternalScanner{}
	p := []core.Parameter{{Name: "id", Location: "query", SourceURL: "http://x/a"}}
	s.unscheduledParams("http://x/", "GET", p)
	s.resetScheduledParams()
	if got := s.unscheduledParams("http://x/", "GET", p); len(got) != 1 {
		t.Fatalf("after reset the parameter must be schedulable again, got %d", len(got))
	}
}

func TestDetectorFiltersAreComplementary(t *testing.T) {
	only, except := onlyDetectors(priorityDetectors), exceptDetectors(priorityDetectors)
	for _, name := range []string{"sqli", "xss", "cmdi", "emailinj", "htmlinj", "domclobber", "unknown"} {
		if only(name) == except(name) {
			t.Errorf("%q must run in exactly one of the two passes", name)
		}
	}
	if !only("sqli") || except("sqli") {
		t.Error("sqli is a priority detector and must run in the first pass only")
	}
}

func TestParamKeyTreatsCookieAsSessionWide(t *testing.T) {
	a := core.Parameter{Name: "PHPSESSID", Location: "cookie", SourceURL: "https://t/a"}
	b := core.Parameter{Name: "PHPSESSID", Location: "cookie", SourceURL: "https://t/b"}
	if paramKey("https://t/", "GET", a) != paramKey("https://t/", "GET", b) {
		t.Fatal("the same cookie seen on two pages must be one injection point")
	}
	q1 := core.Parameter{Name: "id", Location: "query", SourceURL: "https://t/a"}
	q2 := core.Parameter{Name: "id", Location: "query", SourceURL: "https://t/b"}
	if paramKey("https://t/", "GET", q1) == paramKey("https://t/", "GET", q2) {
		t.Fatal("the same query name on two endpoints must stay separate")
	}
}
