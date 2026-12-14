package session

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestStoreRoundTrip(t *testing.T) {
	st := NewStore(filepath.Join(t.TempDir(), "sessions"))
	in := Saved{Name: "dvwa", Host: "x.test:4280", Cookies: "PHPSESSID=abc", Headers: map[string]string{"Authorization": "Bearer t"}}
	if err := st.Save(in); err != nil {
		t.Fatal(err)
	}
	got, err := st.Load("dvwa", "X.test:4280") // host match is case-insensitive
	if err != nil {
		t.Fatal(err)
	}
	if got.Cookies != in.Cookies || got.Headers["Authorization"] != "Bearer t" || got.SavedAt.IsZero() {
		t.Errorf("round trip lost data: %+v", got)
	}
}

func TestStoreRefusesOtherHost(t *testing.T) {
	st := NewStore(t.TempDir())
	if err := st.Save(Saved{Name: "a", Host: "one.test", Cookies: "s=1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load("a", "two.test"); !errors.Is(err, ErrHostMismatch) {
		t.Fatalf("loading for another host must fail with ErrHostMismatch, got %v", err)
	}
}

func TestStoreRejectsBadNamesAndEmptySessions(t *testing.T) {
	st := NewStore(t.TempDir())
	for _, name := range []string{"", "../evil", "a/b", ".hidden", "x y", "a\x00b"} {
		if err := st.Save(Saved{Name: name, Host: "h", Cookies: "c=1"}); err == nil {
			t.Errorf("name %q must be rejected", name)
		}
		if _, err := st.Load(name, ""); err == nil {
			t.Errorf("loading name %q must be rejected", name)
		}
	}
	if err := st.Save(Saved{Name: "ok", Host: "h"}); err == nil {
		t.Error("a session without cookies or headers must not be saved")
	}
	if err := st.Save(Saved{Name: "ok", Cookies: "c=1"}); err == nil {
		t.Error("a session without a host must not be saved")
	}
}

func TestStoreFilesArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	dir := filepath.Join(t.TempDir(), "sessions")
	st := NewStore(dir)
	if err := st.Save(Saved{Name: "p", Host: "h", Cookies: "c=1"}); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(filepath.Join(dir, "p.json"))
	di, _ := os.Stat(dir)
	if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
		t.Errorf("file %v dir %v, want 0600 and 0700", fi.Mode().Perm(), di.Mode().Perm())
	}
}

func TestStoreListAndDelete(t *testing.T) {
	st := NewStore(t.TempDir())
	if got, err := st.List(); err != nil || len(got) != 0 {
		t.Fatalf("empty store: %v %v", got, err)
	}
	_ = st.Save(Saved{Name: "a", Host: "h", Cookies: "c=1"})
	_ = st.Save(Saved{Name: "b", Host: "h", Cookies: "c=2"})
	if got, _ := st.List(); len(got) != 2 {
		t.Fatalf("list = %d, want 2", len(got))
	}
	if err := st.Delete("a"); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("a"); err == nil {
		t.Error("deleting a missing session must fail")
	}
}

func TestHostOf(t *testing.T) {
	if h, err := HostOf("https://Pentest-Ground.com:4280/x?y=1"); err != nil || h != "pentest-ground.com:4280" {
		t.Errorf("HostOf = %q, %v", h, err)
	}
	if _, err := HostOf("not a url"); err == nil {
		t.Error("expected an error for a non-URL")
	}
}
