package zap

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRemoveAbandoned(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp) // Windows
	inUse, release, err := newHome()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	killed, dead, err := newHome()
	if err != nil {
		t.Fatal(err)
	}
	dead() // the system drops the lock of a killed process
	if err := os.WriteFile(filepath.Join(killed, "zap.properties"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	mkdir := func(name string, age time.Duration) string {
		dir := filepath.Join(tmp, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		when := time.Now().Add(-age)
		if err := os.Chtimes(dir, when, when); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	fresh, old, foreign := mkdir(homePrefix+"1", 0), mkdir(homePrefix+"2", time.Hour), mkdir("other", time.Hour)
	link := filepath.Join(tmp, homePrefix+"link")
	if err := os.Symlink(foreign, link); err != nil {
		t.Skip(err)
	}
	removeAbandoned()
	for dir, want := range map[string]bool{inUse: true, killed: false, fresh: true, old: false, foreign: true} {
		if _, err := os.Stat(dir); (err == nil) != want {
			t.Errorf("%s: kept = %v, want %v", filepath.Base(dir), err == nil, want)
		}
	}
}

func TestCleanUp(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	home, release, err := newHome()
	if err != nil {
		t.Fatal(err)
	}
	killed, kill := context.WithCancel(t.Context())
	exited := make(chan struct{})
	context.AfterFunc(killed, func() { close(exited) })
	z := &process{home: home, release: release, cancel: kill, exited: exited}
	liveMu.Lock()
	live[z] = true
	liveMu.Unlock()
	CleanUp()
	if killed.Err() == nil {
		t.Error("ZAP was not killed")
	}
	if _, err := os.Stat(home); err == nil {
		t.Error("its files are still there")
	}
	z.stop() // Run does it again
}
