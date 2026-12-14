package scanner

import (
	"context"
	"testing"
	"time"
)

func TestTargetTimeContextLeavesTimeForLaterTargets(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ctx, cancelTarget := targetTimeContext(parent, true)
	defer cancelTarget()
	deadline, _ := ctx.Deadline()
	if got := time.Until(deadline); got > 6*time.Second {
		t.Fatalf("first of several targets got %s of 10s; it must leave at least half", got)
	}

	last, cancelLast := targetTimeContext(parent, false)
	defer cancelLast()
	parentDeadline, _ := parent.Deadline()
	lastDeadline, _ := last.Deadline()
	if !lastDeadline.Equal(parentDeadline) {
		t.Fatal("the last target must keep all remaining time")
	}
}

func TestOriginOf(t *testing.T) {
	if got := originOf("https://example.com:4280/a/b?x=1"); got != "https://example.com:4280" {
		t.Fatalf("origin = %q", got)
	}
	if originOf("not a url") != "" {
		t.Fatal("a non-URL has no origin")
	}
}
