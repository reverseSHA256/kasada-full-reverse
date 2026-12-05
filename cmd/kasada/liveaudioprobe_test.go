package main

import "testing"

// The program probes MP3 decoding with
//
//	var a = new Audio("data:audio/mpeg;base64,...");
//	a.onloadedmetadata = function(){ resolve(a.duration) }
//
// and the fixture never fired any media event, so that collector's promise
// (field `mps`) could never settle. Found with LIVE904_PROMISES=1: the promise
// created at step 35,115 sits on the Audio / onloadedmetadata chain.
//
// The decoded duration is the fingerprint — it varies by platform decoder — so
// it was MEASURED, not chosen. The exact 695-character data URI the program
// builds was captured off the running program and loaded for real in Chrome
// 152, the same headless Chrome whose /tl the live host accepted:
//
//	duration        0.216        (0.21599999999999999756 as a double)
//	readyState      1 at loadedmetadata, networkState 2
//	event order     durationchange, loadedmetadata, suspend,
//	                loadeddata, canplay, canplaythrough
//	canPlayType("audio/mpeg") -> "probably"

func TestLiveAudioDurationMatchesTheChromeMeasurement(t *testing.T) {
	d, ok := liveAudioDuration(liveAudioProbeSource)
	if !ok {
		t.Fatal("the captured audio probe source was not recognised")
	}
	if d != 0.216 {
		t.Fatalf("decoded duration %v, want 0.216 (measured in Chrome 152)", d)
	}
}

func TestLiveAudioDurationRefusesAnUnmeasuredSource(t *testing.T) {
	// An unmeasured source must come back unanswered, so it shows up as an
	// unsettled collector instead of being given an invented duration.
	for _, src := range []string{
		"", "data:audio/mpeg;base64,AAAA", "data:audio/ogg;base64,AAAA",
		liveAudioProbeSource + "A",
	} {
		if d, ok := liveAudioDuration(src); ok {
			t.Fatalf("source %q was answered with duration %v", src[:min(len(src), 40)], d)
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
