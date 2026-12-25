package zap

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ZAP's files hold the recorded traffic, session cookies included, and the keys
// of its API and proxy. They live in a private directory per run, which is
// deleted at the end. A vigil that was killed cannot do that, so the next run
// deletes what it finds abandoned. A lock on lockName, which the system drops
// with the process, tells the two apart.
const (
	homePrefix = "vigil-zap-"
	lockName   = "lock"
	// A directory without a lock file may just have been created.
	unlockedAge = time.Minute
)

// newHome creates the directory of one run. release must be called before it is
// deleted.
func newHome() (dir string, release func(), err error) {
	for range 3 { // another run may take the new directory for an abandoned one
		if dir, err = os.MkdirTemp("", homePrefix); err != nil { // 0700
			return "", nil, err
		}
		if release, err = lock(filepath.Join(dir, lockName)); err == nil {
			return dir, release, nil
		}
		_ = os.RemoveAll(dir)
	}
	return "", nil, err
}

// removeAbandoned deletes the directories of runs that were killed.
func removeAbandoned() {
	dirs, _ := filepath.Glob(filepath.Join(os.TempDir(), homePrefix+"*"))
	for _, dir := range dirs {
		fi, err := os.Lstat(dir)
		if err != nil || !fi.IsDir() || !isOwn(fi) {
			continue
		}
		file := filepath.Join(dir, lockName)
		if _, err := os.Lstat(file); errors.Is(err, os.ErrNotExist) {
			if time.Since(fi.ModTime()) > unlockedAge {
				_ = os.RemoveAll(dir)
			}
			continue
		}
		release, err := lock(file)
		if err != nil {
			continue // in use
		}
		release()
		_ = os.RemoveAll(dir)
	}
}

var (
	liveMu sync.Mutex
	live   = map[*process]bool{}
)

// CleanUp kills every running ZAP and deletes its files. It is for a program
// that is about to exit without waiting for Run to return.
func CleanUp() {
	liveMu.Lock()
	var all []*process
	for z := range live {
		all = append(all, z)
	}
	liveMu.Unlock()
	for _, z := range all {
		z.stop()
	}
}
