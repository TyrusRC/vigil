package scanner

import (
	"context"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	nethttp "net/http"

	"github.com/TyrusRC/vigil/internal/core"
	"github.com/TyrusRC/vigil/internal/http"
)

func mustTargets(t *testing.T, urls ...string) []*core.Target {
	t.Helper()
	var out []*core.Target
	for _, u := range urls {
		target, err := core.NewTarget(u)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, target)
	}
	return out
}

func TestRunStatus_ReportsEachTarget(t *testing.T) {
	r := newRunStatus(mustTargets(t, "https://a.test/", "https://b.test/", "https://c.test/"))
	r.page("https://a.test/", "", nil, nil)
	r.page("https://b.test/", "", nil, nil)
	r.page("https://b.test/crawled", StopTimeLimit, []string{"cut short"}, []string{"q (query)", "q (query)"})
	r.problem("https://c.test/", StopInterrupted, "not scanned")

	got, reason := r.finish()
	if reason != StopInterrupted {
		t.Errorf("overall reason = %q", reason)
	}
	for i, want := range []string{TargetComplete, TargetIncomplete, TargetNotScanned} {
		if got[i].Status != want {
			t.Errorf("%s: status %q, want %q", got[i].URL, got[i].Status, want)
		}
	}
	if b := got[1]; b.Pages != 2 || !slices.Equal(b.UntestedParameters, []string{"q (query)"}) ||
		!slices.Equal(b.Errors, []string{"https://b.test/crawled: cut short"}) {
		t.Errorf("target b = %+v", b)
	}
}

func TestStopReasonOf(t *testing.T) {
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	for want, ctx := range map[string]context.Context{"": context.Background(), StopTimeLimit: expired, StopInterrupted: cancelled} {
		if got := stopReasonOf(ctx); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestAnswers(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(nethttp.ResponseWriter, *nethttp.Request) {}))
	client := http.NewClient()
	if !answers(context.Background(), client, srv.URL) {
		t.Error("a live host must count as answering")
	}
	srv.Close()
	client = http.NewClient()
	if answers(context.Background(), client, srv.URL) {
		t.Error("a closed host must not count as answering")
	}
}
