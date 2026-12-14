package cmd

import (
	"strings"
	"testing"

	"github.com/TyrusRC/vigil/internal/session"
)

func TestMaskSecretNeverShowsTheValue(t *testing.T) {
	got := maskSecret("=abcdef1234567890")
	if strings.Contains(got, "cdef") || !strings.HasPrefix(got, "ab") || !strings.Contains(got, "16 chars") {
		t.Errorf("maskSecret leaked or mis-formatted: %q", got)
	}
	if maskSecret("abc") != "****" {
		t.Error("short secrets must be fully masked")
	}
}

func TestApplySavedSessionMergesUnderCommandLine(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	st, _ := openSessionStore()
	if err := st.Save(session.Saved{Name: "s", Host: "x.test", Cookies: "a=1", Headers: map[string]string{"Authorization": "Bearer saved", "X-A": "saved"}}); err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{"X-A": "cli"} // explicit flag must win
	cookies, err := applySavedSession("s", "https://x.test/app", "b=2", headers)
	if err != nil {
		t.Fatal(err)
	}
	if cookies != "a=1; b=2" || headers["Authorization"] != "Bearer saved" || headers["X-A"] != "cli" {
		t.Errorf("merge wrong: cookies=%q headers=%v", cookies, headers)
	}
}

func TestApplySavedSessionRefusesOtherHost(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	st, _ := openSessionStore()
	_ = st.Save(session.Saved{Name: "s", Host: "x.test", Cookies: "a=1"})
	if _, err := applySavedSession("s", "https://evil.test/", "", map[string]string{}); err == nil {
		t.Fatal("a session saved for x.test must not be sent to evil.test")
	}
}

func TestSaveLiveSessionRoundTrip(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := saveLiveSession("n", "https://x.test:8443/", "PHPSESSID=zz", map[string]string{"X-T": "1"}); err != nil {
		t.Fatal(err)
	}
	st, _ := openSessionStore()
	got, err := st.Load("n", "x.test:8443")
	if err != nil || got.Cookies != "PHPSESSID=zz" || got.Headers["X-T"] != "1" {
		t.Errorf("round trip: %+v %v", got, err)
	}
}
