package main

import "testing"

// The envelope collector that enumerates the global inventory finishes inside a
// requestIdleCallback. The fixture recorded window.requestIdleCallback and
// returned undefined without ever invoking the callback, so that field's
// promise stayed pending forever, the Promise.all it belonged to never settled,
// and the Promise.race around it could only lose — which is why the program
// completed its collection and still never sent /tl.
//
// Found with LIVE904_PROMISES=1: of 25 never-settling promises, 10 also had
// reactions attached, and the one created at step 285,601 sits directly on the
// getOwnPropertySymbols / getOwnPropertyNames / filter / map /
// requestIdleCallback chain.
//
// MEASURED in Chrome 152, the same headless Chrome whose /tl the live host
// accepted: requestIdleCallback returns a number, and the callback receives an
// IdleDeadline with didTimeout false and timeRemaining() === 50 on an idle
// page, no own properties, and didTimeout/timeRemaining on its prototype.

func TestLiveIdleDeadlineMatchesTheChromeMeasurement(t *testing.T) {
	if liveIdleDeadlineDidTimeout {
		t.Error("an idle page reports didTimeout false")
	}
	if liveIdleTimeRemainingMS != 50 {
		t.Errorf("timeRemaining() = %v, want 50 (measured in Chrome 152)", liveIdleTimeRemainingMS)
	}
}

func TestLiveIdleCallbackHandlesAreDistinctAndNumeric(t *testing.T) {
	// requestIdleCallback returns a number in Chrome, and two calls must not
	// collide or cancelIdleCallback could cancel the wrong one.
	seen := map[float64]bool{}
	next := liveIdleHandleSource()
	for i := 0; i < 5; i++ {
		h := next()
		if h <= 0 {
			t.Fatalf("handle %v must be a positive number", h)
		}
		if seen[h] {
			t.Fatalf("handle %v was issued twice", h)
		}
		seen[h] = true
	}
}
