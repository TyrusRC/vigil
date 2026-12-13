//go:build linux

package loadguard

import (
	"os"
	"strconv"
	"strings"
)

// linuxProbe compares CPU jiffies between samples from /proc/stat.
type linuxProbe struct{ prev cpuTimes }

func newProbe() probe {
	prev, ok := readCPU()
	if !ok {
		return nil
	}
	return &linuxProbe{prev: prev}
}

func (p *linuxProbe) overloaded() (bool, bool) {
	cur, ok := readCPU()
	if !ok {
		return false, false
	}
	frac := busyFraction(p.prev, cur)
	p.prev = cur
	return frac > BusyThreshold, true
}

// readCPU parses the aggregate "cpu" line of /proc/stat.
func readCPU() (cpuTimes, bool) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuTimes{}, false
	}
	line, _, _ := strings.Cut(string(data), "\n")
	return parseCPULine(line)
}

// parseCPULine reads "cpu user nice system idle iowait irq softirq steal ...".
func parseCPULine(line string) (cpuTimes, bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return cpuTimes{}, false
	}
	var vals []uint64
	for _, f := range fields[1:] {
		v, err := strconv.ParseUint(f, 10, 64)
		if err != nil {
			return cpuTimes{}, false
		}
		vals = append(vals, v)
	}
	var total uint64
	for _, v := range vals {
		total += v
	}
	idle := vals[3]
	if len(vals) > 4 {
		idle += vals[4] // iowait is not CPU pressure
	}
	return cpuTimes{busy: total - idle, total: total}, true
}
