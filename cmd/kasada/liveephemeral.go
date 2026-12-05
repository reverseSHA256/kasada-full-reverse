package main

import "os"

// LIVE_EPHEMERAL=1 drops the per-solve artifacts that only research reads.
// A production solve takes the /tl body from liveCapturedXHRs (in-process)
// or vm-payload.bin (isolated child), never from the run's diagnostic JSON or
// the raw response dumps, yet those were ~1.5 MB and ~30 files a solve
// (run904-go.json alone 246 KB, ips.js saved twice): ~50 MB/s and ~1,000
// files/s at 2k CPM (measured 2026-10-29, remaining.md §11.83). Kept: ips.js
// (the VM reads it), the child spec/payload files, tl-requests.json and its
// body, headers.json, solved.json, solve.json and a small run904-go.json.
var liveEphemeral = os.Getenv("LIVE_EPHEMERAL") == "1"

// liveDiagJSON is writeJSON for a diagnostic-only artifact.
func liveDiagJSON(path string, v any) error {
	if liveEphemeral {
		return nil
	}
	return writeJSON(path, v)
}
