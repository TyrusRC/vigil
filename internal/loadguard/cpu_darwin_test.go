//go:build darwin

package loadguard

import "testing"

func TestParseLoadavg(t *testing.T) {
	if v, ok := parseLoadavg("{ 1.52 1.40 1.31 }\n"); !ok || v != 1.52 {
		t.Errorf("got %v %v", v, ok)
	}
	if _, ok := parseLoadavg("garbage"); ok {
		t.Error("garbage accepted")
	}
}
