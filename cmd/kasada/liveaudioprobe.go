package main

// MP3 decode probe.
//
// The program builds a 695-character audio/mpeg data URI, hands it to
// new Audio(), sets onloadedmetadata and resolves a collector with the decoded
// duration. The fixture fired no media events at all, so that collector (field
// `mps`) could never settle, the Promise.all it belongs to never settled, and
// the Promise.race around it could only lose. Found with LIVE904_PROMISES=1:
// the promise created at step 35,115 sits on the Audio / onloadedmetadata
// chain.
//
// The decoded duration IS the fingerprint — it differs between platform
// decoders — so it is MEASURED, never chosen. The exact source below was
// captured off the running program and loaded for real in Chrome 152, the same
// headless Chrome whose /tl the live host accepted (no x-kpsdk-r,
// x-kpsdk-cr: true):
//
//	duration     0.216   (0.21599999999999999756 as a double)
//	readyState   1 at loadedmetadata, networkState 2
//	events       durationchange, loadedmetadata, suspend, loadeddata,
//	             canplay, canplaythrough
//	canPlayType("audio/mpeg") -> "probably"
//
// Only a measured source is answered. An unmeasured one is left unanswered and
// reported in audio_sources, so it surfaces as an unsettled collector rather
// than being handed an invented duration.

import (
	"sort"
	"strconv"
	"strings"
)

// liveAudioProbeSource is the exact data URI the 904 program builds.
const liveAudioProbeSource = "data:audio/mpeg;base64,/+NIZAAAAAAAAAAAAAAAAAAAAAAAWGluZwAAAA8AAAAAAAACQABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQECAgICAgICAgICAgICAgICAgICAgICAgICAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwP////////////////////////////////8AAAAKTEFNRTMuOThyBCgAAAAAAAAAABQIJAbALQABmgAAAkDGbPjAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/+MYZAAAAAGkAAAAAAAAA0gAAAAATEFNRTMuOTguMlVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV/+MYZDMAAAGkAAAAAAAAA0gAAAAAVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV/+MYZGYAAAGkAAAAAAAAA0gAAAAAVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"

// liveAudioMeasuredDurations maps a measured source to its decoded duration.
var liveAudioMeasuredDurations = map[string]float64{
	liveAudioProbeSource: 0.216,
}

// liveAudioReadyStateAtMetadata and liveAudioNetworkStateAtMetadata are the
// measured element states when loadedmetadata fires.
const (
	liveAudioReadyStateAtMetadata   = 1.0
	liveAudioNetworkStateAtMetadata = 2.0
)

// liveAudioDuration reports the measured decoded duration for a source.
func liveAudioDuration(source string) (float64, bool) {
	d, ok := liveAudioMeasuredDurations[source]
	return d, ok
}

// liveAudioDurationsJS renders the measured duration table as a JS object
// literal, so the oracle fixture and the Go fixture answer from one measurement.
func liveAudioDurationsJS() string {
	keys := make([]string, 0, len(liveAudioMeasuredDurations))
	for src := range liveAudioMeasuredDurations {
		keys = append(keys, src)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, src := range keys {
		parts[i] = strconv.Quote(src) + ":" +
			strconv.FormatFloat(liveAudioMeasuredDurations[src], 'g', -1, 64)
	}
	return "{" + strings.Join(parts, ",") + "}"
}
