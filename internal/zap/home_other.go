//go:build !unix

package zap

import (
	"errors"
	"os"
)

// lock takes the lock on the file at path, creating it if needed. Windows does
// not delete a file that is open, so a file that can be deleted has no owner.
func lock(path string) (release func(), err error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	return func() { f.Close() }, nil
}

func isOwn(os.FileInfo) bool { return true } // the temp directory is per user
