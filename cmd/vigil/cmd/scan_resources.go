package cmd

import (
	"context"
	"fmt"
	"os"
	"runtime"

	"github.com/TyrusRC/vigil/internal/loadguard"
)

// Resource limits keep a long scan from starving the rest of the machine.
// Without a cap Go uses every core, and 10 parallel params x detectors plus a
// headless browser can make a laptop or VM unresponsive.
const (
	// autoCPUDivisor: by default use half the cores (at least one), leaving the
	// rest for the desktop and the target's own tooling.
	autoCPUDivisor = 2
	// niceLevel lowers scheduling priority so interactive programs win.
	niceLevel = 10
)

// maxCPU is --max-cpu: how many CPU cores the scan may use (0 = automatic).
var (
	maxCPU      int
	noLoadGuard bool
)

// cpuBudget returns the number of cores to use. An explicit --max-cpu wins,
// then the GOMAXPROCS environment variable (the standard Go knob), then half
// of the available cores.
func cpuBudget(requested, available int, envSet bool) int {
	switch {
	case requested > 0:
		if requested > available {
			return available
		}
		return requested
	case envSet:
		return 0 // leave the runtime's own setting alone
	}
	n := available / autoCPUDivisor
	if n < 1 {
		n = 1
	}
	return n
}

// applyResourceLimits caps CPU cores and lowers process priority. It is
// best-effort: a failure to renice is reported only in verbose mode.
func applyResourceLimits(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !noLoadGuard {
		loadguard.Start(ctx)
	}
	_, envSet := os.LookupEnv("GOMAXPROCS")
	if n := cpuBudget(maxCPU, runtime.NumCPU(), envSet); n > 0 {
		runtime.GOMAXPROCS(n)
	}
	if err := lowerPriority(niceLevel); err != nil && verbose {
		fmt.Fprintf(os.Stderr, "Warning: could not lower process priority: %v\n", err)
	}
}
