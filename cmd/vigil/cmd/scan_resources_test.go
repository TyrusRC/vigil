package cmd

import "testing"

func TestCPUBudget(t *testing.T) {
	cases := []struct {
		name             string
		requested, avail int
		envSet           bool
		want             int
	}{
		{"auto uses half", 0, 10, false, 5},
		{"auto keeps at least one", 0, 1, false, 1},
		{"explicit wins", 3, 10, false, 3},
		{"explicit is clamped", 64, 8, false, 8},
		{"explicit beats env", 2, 8, true, 2},
		{"env respected", 0, 8, true, 0},
	}
	for _, c := range cases {
		if got := cpuBudget(c.requested, c.avail, c.envSet); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}
