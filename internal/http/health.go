package http

import (
	"context"
	"net/url"
	"strings"
	"sync"
)

// HostHealth counts how a host answered over a scan. A request that got any
// HTTP response is a success; only connection-level failures count as failed.
type HostHealth struct {
	OK     int // requests answered
	Failed int // requests that never got a response
	Run    int // consecutive failures up to now
	MaxRun int // longest run of consecutive failures
}

// healthTracker is shared by a client and all its clones, so failures seen by
// per-parameter clones count towards the same host.
type healthTracker struct {
	mu    sync.Mutex
	hosts map[string]*HostHealth
}

func newHealthTracker() *healthTracker {
	return &healthTracker{hosts: make(map[string]*HostHealth)}
}

// record counts one request. A failure caused by the caller giving up (its
// context ended) says nothing about the host and is ignored.
func (t *healthTracker) record(ctx context.Context, host string, ok bool) {
	if t == nil || (!ok && ctx.Err() != nil) {
		return
	}
	host = strings.ToLower(host)
	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.hosts[host]
	if h == nil {
		h = &HostHealth{}
		t.hosts[host] = h
	}
	if ok {
		h.OK++
		h.Run = 0
		return
	}
	h.Failed++
	h.Run++
	h.MaxRun = max(h.MaxRun, h.Run)
}

// HostHealth returns the counters for the host of rawURL.
func (c *Client) HostHealth(rawURL string) HostHealth {
	u, err := url.Parse(rawURL)
	if err != nil || c.health == nil {
		return HostHealth{}
	}
	c.health.mu.Lock()
	defer c.health.mu.Unlock()
	if h := c.health.hosts[strings.ToLower(u.Host)]; h != nil {
		return *h
	}
	return HostHealth{}
}
