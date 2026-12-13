// Package loadguard keeps a scan from overloading the machine it runs on.
// When overall CPU use is high (for example the user is running other heavy
// tools) outbound requests pause until the load drops, so the laptop stays
// responsive. It uses /proc/stat on Linux and the load average on macOS, and is a
// no-op on other platforms.
package loadguard

import (
	"context"
	"sync/atomic"
	"time"
)

const (
	// BusyThreshold is the machine-wide CPU use (0-1) above which requests pause.
	BusyThreshold = 0.85
	// sampleInterval is how often CPU use is measured.
	sampleInterval = time.Second
	// recheckInterval is how often a paused request looks at the flag again.
	recheckInterval = 250 * time.Millisecond
	// maxPause bounds a single pause so a stuck sampler can never hang a scan.
	maxPause = 30 * time.Second
)

// cpuTimes is a snapshot of cumulative CPU jiffies.
type cpuTimes struct{ busy, total uint64 }

// busyFraction returns the share of non-idle time between two snapshots.
func busyFraction(prev, cur cpuTimes) float64 {
	total := cur.total - prev.total
	if cur.total <= prev.total || total == 0 {
		return 0
	}
	busy := cur.busy - prev.busy
	if cur.busy < prev.busy {
		return 0
	}
	f := float64(busy) / float64(total)
	if f > 1 {
		return 1
	}
	return f
}

var overloaded atomic.Bool

// probe reports whether the machine is currently overloaded. ok is false when
// the platform offers no measurement, which turns the guard off.
type probe interface {
	overloaded() (isOverloaded, ok bool)
}

// Start samples machine load until ctx ends. Calling it where load cannot be
// measured is harmless.
func Start(ctx context.Context) {
	p := newProbe()
	if p == nil {
		return
	}
	go func() {
		t := time.NewTicker(sampleInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				overloaded.Store(false)
				return
			case <-t.C:
				if over, ok := p.overloaded(); ok {
					overloaded.Store(over)
				}
			}
		}
	}()
}

// Wait blocks while the machine is overloaded, for at most maxPause, and
// returns early with ctx's error if ctx ends.
func Wait(ctx context.Context) error {
	if !overloaded.Load() {
		return nil
	}
	deadline := time.NewTimer(maxPause)
	defer deadline.Stop()
	tick := time.NewTicker(recheckInterval)
	defer tick.Stop()
	for overloaded.Load() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return nil
		case <-tick.C:
		}
	}
	return nil
}
