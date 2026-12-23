package cmd

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"

	vigilhttp "github.com/TyrusRC/vigil/internal/http"
)

// --dry-run promises that no traffic is sent, so recon must not probe.
func TestAutoConfigSendsNoTrafficOnDryRun(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()

	prevDry, prevProfile := dryRun, profile
	defer func() { dryRun, profile = prevDry, prevProfile }()
	dryRun, profile = true, ""

	autoConfig(&cobra.Command{}, []string{srv.URL + "/"}, vigilhttp.NewClient())
	if n := hits.Load(); n != 0 {
		t.Fatalf("recon sent %d requests during --dry-run", n)
	}
}

func TestAutoConfigBacksOffWhenTargetRateLimits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-RateLimit-Limit", "60")
	}))
	defer srv.Close()

	prevDry, prevRate, prevProfile := dryRun, ratePerSec, profile
	defer func() { dryRun, ratePerSec, profile = prevDry, prevRate, prevProfile }()
	dryRun, ratePerSec, profile = false, 0, "quick"

	autoConfig(&cobra.Command{}, []string{srv.URL + "/"}, vigilhttp.NewClient())
	if ratePerSec != autoRateLimitPerSec {
		t.Fatalf("rate = %v, want %v", ratePerSec, float64(autoRateLimitPerSec))
	}
}
