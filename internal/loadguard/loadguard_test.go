package loadguard

import (
	"context"
	"testing"
	"time"
)

func TestBusyFraction(t *testing.T) {
	if got := busyFraction(cpuTimes{10, 100}, cpuTimes{60, 200}); got != 0.5 {
		t.Errorf("got %v, want 0.5", got)
	}
	if got := busyFraction(cpuTimes{10, 100}, cpuTimes{10, 100}); got != 0 {
		t.Errorf("no elapsed time: got %v, want 0", got)
	}
	if got := busyFraction(cpuTimes{50, 100}, cpuTimes{40, 200}); got != 0 {
		t.Errorf("counter reset: got %v, want 0", got)
	}
}

func TestWaitReturnsImmediatelyWhenIdle(t *testing.T) {
	overloaded.Store(false)
	start := time.Now()
	if err := Wait(context.Background()); err != nil || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("idle Wait blocked: err=%v after %v", err, time.Since(start))
	}
}

func TestWaitHonoursCancelWhileOverloaded(t *testing.T) {
	overloaded.Store(true)
	defer overloaded.Store(false)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := Wait(ctx); err == nil {
		t.Fatal("want context error while overloaded")
	}
}
