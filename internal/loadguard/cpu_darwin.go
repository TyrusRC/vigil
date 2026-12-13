//go:build darwin

package loadguard

import (
	"context"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// loadavgPerCore is the 1-minute load average per core above which the
	// machine counts as overloaded. The load average lags, so this is a coarse
	// brake rather than a precise one.
	loadavgPerCore = 1.0
	// sysctlTimeout bounds the sysctl call so a stuck child cannot stall sampling.
	sysctlTimeout = 2 * time.Second
)

// darwinProbe reads the load average via sysctl (no cgo needed).
type darwinProbe struct{ cores float64 }

func newProbe() probe {
	if _, err := exec.LookPath("sysctl"); err != nil {
		return nil
	}
	return &darwinProbe{cores: float64(runtime.NumCPU())}
}

func (p *darwinProbe) overloaded() (bool, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), sysctlTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "sysctl", "-n", "vm.loadavg").Output()
	if err != nil {
		return false, false
	}
	load, ok := parseLoadavg(string(out))
	if !ok {
		return false, false
	}
	return load/p.cores > loadavgPerCore, true
}

// parseLoadavg extracts the 1-minute figure from "{ 1.52 1.40 1.31 }".
func parseLoadavg(s string) (float64, bool) {
	fields := strings.Fields(strings.Trim(strings.TrimSpace(s), "{}"))
	if len(fields) < 1 {
		return 0, false
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	return v, err == nil
}
