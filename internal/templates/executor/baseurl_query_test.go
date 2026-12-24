package executor

import "testing"

func TestInterpolate_BaseURLPathDropsQuery(t *testing.T) {
	e := &Executor{}
	vars := map[string]interface{}{"BaseURL": "http://h/s?q=a#f"}
	if got := e.interpolate("{{BaseURL}}/x.php?d=1", vars); got != "http://h/s/x.php?d=1" {
		t.Errorf("path probe = %q", got)
	}
	if got := e.interpolate("{{BaseURL}}", vars); got != "http://h/s?q=a#f" {
		t.Errorf("bare BaseURL = %q", got)
	}
}
