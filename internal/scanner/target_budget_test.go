package scanner

import (
	"context"
	"testing"
	"time"
)

func TestTargetTimeContext(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()

	// The first of many targets — usually the site root — keeps half: a long
	// tail of crawled pages must not squeeze it down to a sliver.
	root, cancelRoot := targetTimeContext(parent, 0, 24)
	defer cancelRoot()
	rootDeadline, _ := root.Deadline()
	if got := time.Until(rootDeadline); got < 5*time.Minute || got > 7*time.Minute {
		t.Fatalf("root target of 24 got %s of 12m; want roughly half", got)
	}

	// A later target shares what's left evenly by how many remain, not a
	// shrinking half-of-half-of-half that reaches 0s a few targets in.
	mid, cancelMid := targetTimeContext(parent, 1, 24)
	defer cancelMid()
	midDeadline, _ := mid.Deadline()
	if got := time.Until(midDeadline); got < 10*time.Second {
		t.Fatalf("second of 24 targets got %s; must not be squeezed to near zero", got)
	}

	last, cancelLast := targetTimeContext(parent, 23, 24)
	defer cancelLast()
	parentDeadline, _ := parent.Deadline()
	lastDeadline, _ := last.Deadline()
	if !lastDeadline.Equal(parentDeadline) {
		t.Fatal("the last target must keep all remaining time")
	}

	single, cancelSingle := targetTimeContext(parent, 0, 1)
	defer cancelSingle()
	singleDeadline, _ := single.Deadline()
	if !singleDeadline.Equal(parentDeadline) {
		t.Fatal("a single-target scan must keep the full budget")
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
