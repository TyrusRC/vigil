package session

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "sessions")
	return NewStore(dir), dir
}

func TestSavedSessionIsEncryptedOnDisk(t *testing.T) {
	t.Setenv(KeyEnv, "")
	st, dir := newTestStore(t)
	if err := st.Save(Saved{Name: "a", Host: "x.test", Cookies: "PHPSESSID=supersecretvalue"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "a.json"))
	if strings.Contains(string(raw), "supersecretvalue") || !strings.HasPrefix(string(raw), sealPrefix) {
		t.Fatalf("session file is not sealed: %.60s", raw)
	}
	got, err := st.Load("a", "x.test")
	if err != nil || got.Cookies != "PHPSESSID=supersecretvalue" {
		t.Fatalf("round trip failed: %+v %v", got, err)
	}
	info, err := os.Stat(KeyFile(dir))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 && os.PathSeparator == '/' {
		t.Errorf("key file mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestWrongKeyIsRejected(t *testing.T) {
	t.Setenv(KeyEnv, "passphrase-one")
	st, _ := newTestStore(t)
	if err := st.Save(Saved{Name: "a", Host: "x.test", Cookies: "c=1"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv(KeyEnv, "passphrase-two")
	if _, err := st.Load("a", ""); err == nil || !strings.Contains(err.Error(), "wrong key") {
		t.Fatalf("want wrong key error, got %v", err)
	}
	t.Setenv(KeyEnv, "passphrase-one")
	if _, err := st.Load("a", ""); err != nil {
		t.Fatalf("right passphrase must open it: %v", err)
	}
}

func TestLegacyPlaintextSessionStillLoads(t *testing.T) {
	t.Setenv(KeyEnv, "")
	st, dir := newTestStore(t)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := `{"name":"old","host":"x.test","cookies":"c=1","saved_at":"2026-01-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(dir, "old.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := st.Load("old", "x.test")
	if err != nil || got.Cookies != "c=1" {
		t.Fatalf("legacy load: %+v %v", got, err)
	}
}

func TestMissingKeyFileExplainsItself(t *testing.T) {
	t.Setenv(KeyEnv, "")
	st, dir := newTestStore(t)
	if err := st.Save(Saved{Name: "a", Host: "x.test", Cookies: "c=1"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(KeyFile(dir)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load("a", ""); err == nil || !strings.Contains(err.Error(), "key file") {
		t.Fatalf("want a missing key file error, got %v", err)
	}
}

func TestKeyFingerprintIsStable(t *testing.T) {
	t.Setenv(KeyEnv, "")
	st, dir := newTestStore(t)
	_ = st.Save(Saved{Name: "a", Host: "x.test", Cookies: "c=1"})
	a, err := KeyFingerprint(dir)
	b, _ := KeyFingerprint(dir)
	if err != nil || a == "" || a != b {
		t.Fatalf("fingerprint %q %q %v", a, b, err)
	}
}
