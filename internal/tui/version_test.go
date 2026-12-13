package tui

import "testing"

func TestDisplayVersion(t *testing.T) {
	for in, want := range map[string]string{"v0.0.1": "v0.0.1", "0.0.1": "v0.0.1", "dev": "dev", "": ""} {
		if got := displayVersion(in); got != want {
			t.Errorf("displayVersion(%q)=%q want %q", in, got, want)
		}
	}
}

func TestUnconfirmedNote(t *testing.T) {
	if unconfirmedNote("low") != ", unconfirmed" || unconfirmedNote("high") != "" || unconfirmedNote("") != "" {
		t.Error("unconfirmedNote should flag only low confidence")
	}
}
