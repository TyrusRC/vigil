//go:build linux

package loadguard

import "testing"

func TestParseCPULine(t *testing.T) {
	got, ok := parseCPULine("cpu  100 0 50 800 50 0 0 0 0 0")
	if !ok {
		t.Fatal("parse failed")
	}
	// total 1000, idle+iowait 850 -> busy 150
	if got.total != 1000 || got.busy != 150 {
		t.Errorf("got %+v", got)
	}
	if _, ok := parseCPULine("intr 1 2 3"); ok {
		t.Error("non-cpu line accepted")
	}
}
