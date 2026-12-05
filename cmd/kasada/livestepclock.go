package main

// LIVE_VM_STEP_US=<microseconds per VM step>: let Date.now and
// performance.now advance with executed work, not only with the timer queue.
//
// MEASURED (2026-10-26, twitch Chrome-doc replay, steps 728111-736167): with
// the timer-only clock Date.now() returned the same millisecond across 8,000+
// steps of synchronous collection, so every duration the SDK measures was 0
// and timing benchmarks (rows 288/327/434/326) came out far from Chrome's
// (104 vs 27414). Real Chrome reached the /tl key ~1.2 s after /fp. Off unless
// set; resolutions follow Chrome: Date 1 ms, performance 0.1 ms (non-isolated).

import (
	"math"
	"os"
	"strconv"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

var liveStepKernel *vm.LiveKernel

func liveStepMicros() float64 {
	us, err := strconv.ParseFloat(os.Getenv("LIVE_VM_STEP_US"), 64)
	if err != nil || us <= 0 {
		// A phone is slow enough that the SDK's own collector timings are
		// non-zero on most rows (livemobile.go), so its work clock is always on.
		return liveMobileStepMicros
	}
	return us
}

// liveHostCostMS is time spent inside host calls (native work the VM step
// count cannot see), charged per call by the host-event recorder.
var liveHostCostMS float64

// liveStepOffsetMS is the work-time elapsed so far, in milliseconds.
func liveStepOffsetMS() float64 {
	us := liveStepMicros()
	if us == 0 || liveStepKernel == nil {
		return 0
	}
	return float64(liveStepKernel.TotalSteps())*us/1000 + liveHostCostMS
}

func liveStepClockOn() bool { return liveStepMicros() > 0 }

// liveCoarsen rounds down to Chrome's performance.now resolution.
func liveCoarsen(ms float64) float64 { return math.Floor(ms*10) / 10 }
