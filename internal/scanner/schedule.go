package scanner

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/TyrusRC/vigil/internal/core"
)

// Per-tier limits on how many parameters one target schedules. Tier 1 and 2
// hold the high-yield parameters (ids, file names, form fields), so the limits
// are generous; tier 3 is the low-value long tail and stays small. Anything
// cut is recorded as dropped so reports can say so.
const (
	maxTier1Params = 60
	maxTier2Params = 60
	maxTier3Params = 15
)

// capTier keeps the first limit parameters of tier and appends the rest to
// dropped.
func capTier(tier []core.Parameter, limit int, dropped []core.Parameter) ([]core.Parameter, []core.Parameter) {
	if len(tier) <= limit {
		return tier, dropped
	}
	return tier[:limit], append(dropped, tier[limit:]...)
}

// recordSchedule notes in the coverage tracker which parameters will be tested
// and which were cut, and says so on stderr when any were cut.
func (s *InternalScanner) recordSchedule(targetURL string, scheduled [][]core.Parameter, dropped []core.Parameter) {
	if s.coverageTracker != nil {
		for _, tier := range scheduled {
			for _, p := range tier {
				s.coverageTracker.Record(CoverageRecord{URL: targetURL, Parameter: p.Name, Location: p.Location, Detector: "all", Status: StatusScheduled})
			}
		}
		for _, p := range dropped {
			s.coverageTracker.Record(CoverageRecord{URL: targetURL, Parameter: p.Name, Location: p.Location, Detector: "all", Status: StatusDroppedCap})
		}
	}
	if len(dropped) > 0 {
		s.shortfall.add(StopParameterLimit, "%d parameters not tested: over the per-page limit", len(dropped))
		s.shortfall.addUntested(paramLabels(dropped))
		fmt.Fprintf(os.Stderr, "[!] %d low-priority parameter(s) were not scheduled (per-tier limit); see the coverage summary\n", len(dropped))
	}
}

// paramLabels renders parameters as "name (location)".
func paramLabels(params []core.Parameter) []string {
	out := make([]string, len(params))
	for i, p := range params {
		out[i] = p.Name + " (" + p.Location + ")"
	}
	return out
}

// parameterPhaseShare is the fraction of the remaining scan time the
// parameter-injection phase may use before later phases get their turn.
const parameterPhaseShare = 0.6

// parameterPhaseContext limits the parameter phase to a share of the time left
// on ctx. Without a deadline there is nothing to share, so ctx is returned.
func parameterPhaseContext(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return ctx, func() {}
	}
	budget := time.Duration(float64(time.Until(deadline)) * parameterPhaseShare)
	return context.WithTimeout(ctx, budget)
}

// paramKey identifies a parameter by where it is submitted, not just its name:
// "id" on two endpoints are two different injection points.
func paramKey(targetURL, method string, p core.Parameter) string {
	endpoint := targetURL
	if p.SourceURL != "" {
		endpoint = p.SourceURL
	}
	origin := originOf(endpoint)
	if p.Location == "cookie" || p.Location == "header" {
		// A cookie or header is sent with every request of the session, so it
		// is one injection point per host however many pages it was seen on.
		endpoint = origin
	}
	if i := strings.IndexAny(endpoint, "?#"); i >= 0 {
		endpoint = endpoint[:i]
	}
	m := method
	if p.Method != "" {
		m = p.Method
	}
	return strings.ToUpper(m) + " " + endpoint + " " + p.Location + ":" + p.Name
}

// unscheduledParams returns the parameters not yet queued for testing during
// this scan and marks them as queued. Crawled targets share one discovered
// parameter set, so without this each target re-tests every field.
func (s *InternalScanner) unscheduledParams(targetURL, method string, params []core.Parameter) []core.Parameter {
	out := params[:0:0]
	for _, p := range params {
		if _, seen := s.scheduledParams.LoadOrStore(paramKey(targetURL, method, p), struct{}{}); seen {
			continue
		}
		out = append(out, p)
	}
	return out
}

// resetScheduledParams forgets which parameters were queued, at the start of a run.
func (s *InternalScanner) resetScheduledParams() {
	s.scheduledParams.Range(func(k, _ any) bool {
		s.scheduledParams.Delete(k)
		return true
	})
}

// priorityDetectors are the classes most likely to find something on any
// parameter; they run on every parameter before the long tail does.
var priorityDetectors = map[string]bool{
	"sqli": true, "xss": true, "cmdi": true, "ssrf": true, "lfi": true,
	"ssti": true, "nosql": true, "redirect": true,
}

// detectorFilter decides whether a detector class runs; nil runs all of them.
type detectorFilter func(name string) bool

// onlyDetectors allows exactly the named classes.
func onlyDetectors(names map[string]bool) detectorFilter {
	return func(name string) bool { return names[name] }
}

// exceptDetectors allows every class except the named ones.
func exceptDetectors(names map[string]bool) detectorFilter {
	return func(name string) bool { return !names[name] }
}
