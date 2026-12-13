package update

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

const (
	// checkInterval is the minimum gap between update lookups.
	checkInterval = 24 * time.Hour
	// noticeTimeout bounds the background lookup so it never delays a command.
	noticeTimeout = 3 * time.Second
	// DisableEnv turns the passive check off.
	DisableEnv = "VIGIL_NO_UPDATE_CHECK"
)

type cacheEntry struct {
	CheckedAt time.Time `json:"checked_at"`
	Latest    string    `json:"latest"`
}

// Notice finds out, at most once a day, whether a newer release exists. It is
// meant to run in a goroutine while the real command works.
type Notice struct {
	cachePath string
	current   string
	client    Client
	now       func() time.Time
}

// NewNotice builds a Notice that keeps its cache under dir.
func NewNotice(dir, current string) *Notice {
	return &Notice{cachePath: filepath.Join(dir, "update-check.json"), current: current, now: time.Now}
}

// Check returns the newer version's tag, or "" when up to date, the check is
// not due, or the lookup failed. It never returns an error: a notice must not
// disturb the command that triggered it.
func (n *Notice) Check(ctx context.Context) string {
	if _, ok := parseVersion(n.current); !ok {
		return ""
	}
	if entry, ok := n.readCache(); ok && n.now().Sub(entry.CheckedAt) < checkInterval {
		if IsNewer(n.current, entry.Latest) {
			return entry.Latest
		}
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, noticeTimeout)
	defer cancel()
	rel, err := n.client.Latest(ctx)
	if err != nil {
		// Remember the attempt so an offline machine is not retried every run.
		n.writeCache(cacheEntry{CheckedAt: n.now()})
		return ""
	}
	n.writeCache(cacheEntry{CheckedAt: n.now(), Latest: rel.Tag})
	if IsNewer(n.current, rel.Tag) {
		return rel.Tag
	}
	return ""
}

func (n *Notice) readCache() (cacheEntry, bool) {
	data, err := os.ReadFile(n.cachePath)
	if err != nil {
		return cacheEntry{}, false
	}
	var e cacheEntry
	if json.Unmarshal(data, &e) != nil {
		return cacheEntry{}, false
	}
	return e, true
}

func (n *Notice) writeCache(e cacheEntry) {
	data, err := json.Marshal(e)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(n.cachePath), 0o700); err != nil {
		return
	}
	_ = os.WriteFile(n.cachePath, data, 0o600)
}
