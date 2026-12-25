package scanner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/http"
)

// Reasons why a scan did not test everything it planned to. They are part of the
// report contract; add new ones, never rename.
const (
	StopInterrupted       = "interrupted"        // the operator stopped the run
	StopTargetUnreachable = "target_unreachable" // the host stopped answering, or never did
	StopTimeLimit         = "time_limit"         // a time limit cut checks short
	StopError             = "error"              // a check or tool failed
	StopToolMissing       = "tool_missing"       // a tool that is part of the scan is not installed
	StopParameterLimit    = "parameter_limit"    // more parameters than the scan tests
	StopUnknown           = "unknown"            // a stored scan that did not record its completeness
)

// stopOrder ranks the reasons, most important first, for a summary of several.
var stopOrder = []string{StopInterrupted, StopTargetUnreachable, StopTimeLimit, StopError, StopToolMissing, StopParameterLimit, StopUnknown}

func worseStop(a, b string) string {
	for _, r := range stopOrder {
		if a == r || b == r {
			return r
		}
	}
	return ""
}

// Target statuses in a report.
const (
	TargetComplete   = "complete"    // every planned check ran and the host kept answering
	TargetIncomplete = "incomplete"  // some checks did not run or did not finish
	TargetNotScanned = "not_scanned" // the scan ended before reaching the target
)

// TargetStatus says how far the scan of one requested target got. A finding that
// is missing from a report proves something only when its target is complete.
type TargetStatus struct {
	URL        string `json:"url"`
	Status     string `json:"status"`
	StopReason string `json:"stop_reason,omitempty"`
	// Pages is how many pages of the target were scanned, itself included.
	Pages  int      `json:"pages"`
	Errors []string `json:"errors,omitempty"`
	// UntestedParameters were found but not (fully) tested: "name (location)".
	UntestedParameters []string `json:"untested_parameters,omitempty"`
}

// shortfall collects what one page's scan did not do.
type shortfall struct {
	mu       sync.Mutex
	reason   string
	errors   []string
	untested []string
}

// add records that something was not done, and why. A nil receiver ignores it,
// so helpers can be used outside Scan.
func (s *shortfall) add(reason, format string, args ...any) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reason = worseStop(s.reason, reason)
	if msg := fmt.Sprintf(format, args...); !slices.Contains(s.errors, msg) {
		s.errors = append(s.errors, msg)
	}
}

func (s *shortfall) addUntested(names []string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.untested = append(s.untested, names...)
}

// result copies the shortfall into r.
func (s *shortfall) result(r *InternalScanResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r.StopReason = s.reason
	r.Errors = append(r.Errors, s.errors...)
	sort.Strings(s.untested)
	r.UntestedParameters = slices.Compact(s.untested)
}

// stopReasonOf translates an ended context.
func stopReasonOf(ctx context.Context) string {
	switch err := ctx.Err(); {
	case err == nil:
		return ""
	case errors.Is(err, context.DeadlineExceeded):
		return StopTimeLimit
	default:
		return StopInterrupted
	}
}

// answers reports whether the host of targetURL still responds, by asking once
// more when the last request to it failed or nothing was ever answered.
func answers(ctx context.Context, client *http.Client, targetURL string) bool {
	h := client.HostHealth(targetURL)
	if h.OK > 0 && h.Run == 0 {
		return true
	}
	_, err := client.Get(ctx, targetURL)
	return err == nil || ctx.Err() != nil // a cancelled probe proves nothing
}

// URL-level checks share one time limit per page: half of the page's remaining
// time, within these bounds.
const (
	minURLPhase = 90 * time.Second
	maxURLPhase = 5 * time.Minute
)

// urlPhaseContext bounds the URL-level phase, so a slow target cannot use up the
// scan, while a run with a long --timeout gives the checks time to finish.
func urlPhaseContext(ctx context.Context) (context.Context, context.CancelFunc) {
	budget := maxURLPhase
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(max(time.Until(deadline)/2, minURLPhase), maxURLPhase)
	}
	return context.WithTimeout(ctx, budget)
}

// runStatus tracks the requested targets of a run.
type runStatus struct {
	mu      sync.Mutex
	targets []*TargetStatus
}

func newRunStatus(targets []*core.Target) *runStatus {
	r := &runStatus{}
	for _, t := range targets {
		r.targets = append(r.targets, &TargetStatus{URL: t.URL()})
	}
	return r
}

// forPage returns the requested targets a scanned page belongs to: the target
// itself, else every target on the page's origin (a crawled page).
func (r *runStatus) forPage(pageURL string) []*TargetStatus {
	var same []*TargetStatus
	for _, t := range r.targets {
		if t.URL == pageURL {
			return []*TargetStatus{t}
		}
		if originOf(t.URL) == originOf(pageURL) {
			same = append(same, t)
		}
	}
	return same
}

// page records the outcome of one scanned page.
func (r *runStatus) page(pageURL, reason string, errs, untested []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.forPage(pageURL) {
		t.Pages++
		t.note(pageURL, reason, errs...)
		t.UntestedParameters = append(t.UntestedParameters, untested...)
	}
}

// problem records something that kept a target from being fully tested outside
// a page scan: a failed crawl or tool, or a page that was never reached.
func (r *runStatus) problem(pageURL, reason string, errs ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.forPage(pageURL) {
		t.note(pageURL, reason, errs...)
	}
}

func (t *TargetStatus) note(pageURL, reason string, errs ...string) {
	t.StopReason = worseStop(t.StopReason, reason)
	for _, e := range errs {
		if pageURL != t.URL && !strings.Contains(e, pageURL) {
			e = pageURL + ": " + e
		}
		if !slices.Contains(t.Errors, e) {
			t.Errors = append(t.Errors, e)
		}
	}
}

// finish settles every target's status and returns them with the run's overall
// stop reason, empty when the run is complete.
func (r *runStatus) finish() (statuses []TargetStatus, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range r.targets {
		switch {
		case t.StopReason == "":
			t.Status = TargetComplete
		case t.Pages == 0:
			t.Status = TargetNotScanned
		default:
			t.Status = TargetIncomplete
		}
		sort.Strings(t.UntestedParameters)
		t.UntestedParameters = slices.Compact(t.UntestedParameters)
		reason = worseStop(reason, t.StopReason)
		statuses = append(statuses, *t)
	}
	return statuses, reason
}

// warnIncomplete tells a person at the terminal what the JSON fields say.
func warnIncomplete(statuses []TargetStatus) {
	for _, t := range statuses {
		if t.Status == TargetComplete {
			continue
		}
		fmt.Fprintf(os.Stderr, "[!] %s: %s (%s) — a missing finding does not mean it is fixed\n", t.URL, strings.ReplaceAll(t.Status, "_", " "), t.StopReason)
		for i, e := range t.Errors {
			if i == 5 {
				fmt.Fprintf(os.Stderr, "    ... and %d more\n", len(t.Errors)-i)
				break
			}
			fmt.Fprintf(os.Stderr, "    - %s\n", e)
		}
	}
}
