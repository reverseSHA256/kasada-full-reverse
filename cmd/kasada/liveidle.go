package main

// requestIdleCallback.
//
// The envelope collector that enumerates the global inventory finishes inside a
// requestIdleCallback. The fixture recorded window.requestIdleCallback and
// returned undefined without ever invoking the callback, so that field's
// promise stayed pending forever, the Promise.all it belonged to never settled,
// and the Promise.race around it could only lose on its 500 ms timeout — which
// is why the program completed its collection and still never sent /tl.
//
// Found by instrument rather than inspection: LIVE904_PROMISES=1 reported 25
// promises that are created and never settle, 10 of which also have reactions
// attached, and the one created at step 285,601 sits directly on the
// getOwnPropertySymbols / getOwnPropertyNames / filter / map /
// requestIdleCallback chain.
//
// MEASURED in Chrome 152 — the same headless Chrome whose /tl the live host
// accepted (no x-kpsdk-r, x-kpsdk-cr: true):
//
//	typeof requestIdleCallback        -> "function"
//	typeof cancelIdleCallback         -> "function"
//	typeof requestIdleCallback(fn)    -> "number"
//	deadline.didTimeout               -> false        (idle page)
//	deadline.timeRemaining()          -> 50
//	Object.getOwnPropertyNames(deadline)                   -> []
//	Object.getOwnPropertyNames(proto of deadline)          -> [didTimeout, timeRemaining, constructor]
//	Object.prototype.toString.call(deadline)               -> "[object IdleDeadline]"
//
// With an explicit {timeout: 1} the same Chrome fired with didTimeout true and
// timeRemaining() 0, because that page was busy. Our fixture has no contention,
// so the idle answer is the self-consistent one; whether the program passed a
// timeout option is recorded on the host event so a wrong choice stays visible
// rather than being assumed away.

// liveIdleDeadlineDidTimeout and liveIdleTimeRemainingMS are the measured
// IdleDeadline values for an idle page.
const (
	liveIdleDeadlineDidTimeout = false
	liveIdleTimeRemainingMS    = 50.0
)

// liveIdleHandleSource returns a generator of distinct positive handles, as
// Chrome's numeric requestIdleCallback handles are. Distinctness matters
// because cancelIdleCallback addresses a callback by handle.
func liveIdleHandleSource() func() float64 {
	next := 0.0
	return func() float64 {
		next++
		return next
	}
}
