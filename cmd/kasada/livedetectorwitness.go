package main

// Detector check attribution.
//
// `loc` was resolved because it THREW, and the throw report names the string
// operands read just before a throw. The four remaining self-flagged checks
// (`crs`, `dpv`, `nppm`, and the semantic half of `bas`/`csc`) do not throw,
// so that instrument cannot see them, and guessing from string-table adjacency
// produced two wrong leads: a brand-check fix that never fired, and an audio
// node fix that changed nothing in the report. Both were measured-correct
// browser behaviour and were kept, but neither was the cause.
//
// This closes that gap. The program builds its telemetry report by writing
// each check's result under the check's own name. Hooking those writes gives
// an ordered boundary: the host APIs called between the write of check A and
// the write of check B are the APIs that B (and whatever ran between them)
// touched. That turns a non-throwing check from invisible into attributable.
//
// Driven by LIVE904_WITNESS=1 so a normal run is unaffected.
import (
	"os"
	"sort"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveDetectorCheckNames are the 38 check names decoded from the telemetry
// report, plus the scalar report fields, so a write of any of them is a
// boundary. Taken from evidence/2026-10-20/detector/decoded-telemetry.json.
var liveDetectorCheckNames = map[string]bool{
	"ao": true, "bas": true, "bfe": true, "cnf": true, "cpl": true, "crs": true,
	"csc": true, "ddt2": true, "dpi": true, "dpv": true, "ecp": true, "esce": true,
	"fif": true, "fsc": true, "gp": true, "gua": true, "hsp": true, "ihs": true,
	"ifw": true, "kbk": true, "loc": true, "ltk": true, "mnt": true, "nl": true,
	"nppm": true, "npf": true, "puam_dev": true, "sab": true, "sas": true,
	"sfc": true, "smc": true, "snp": true, "sos": true, "spd": true, "tnp": true,
	"wbn": true, "wdd": true, "wse": true,
	// Not check names: the program's own decision fields. "verdict" appears
	// ONCE in the 904 string table, adjacent to `x-kpsdk-r` itself, and the
	// throw chains show it being read repeatedly while the telemetry is
	// assembled. Our run sends that telemetry INSTEAD of /tl while real Chrome
	// sends /tl and no telemetry, so something decides between the two.
	"verdict": true, "score": true, "raw": true,
}

// liveDetectorWrite is one observed write of a check name.
type liveDetectorWrite struct {
	Check    string   `json:"check"`
	Sequence int      `json:"sequence"`
	Step     int      `json:"step"`
	HostCall int      `json:"host_call_index"`
	Value    string   `json:"value"`
	APIs     []string `json:"apis_since_previous_check"`
}

var (
	liveDetectorWrites   []liveDetectorWrite
	liveDetectorWitnessN int
)

// installLiveDetectorWitness hooks writes of the check names. steps and calls
// report the kernel step count and the host-call log, so each write is pinned
// to both streams.
//
// It CHAINS any observer already installed (the envelope audit installs one),
// rather than replacing it, so both instruments can run in the same pass.
func installLiveDetectorWitness(r *vm.LiveCoreRealm, steps func() int, calls *[]bootstrapHostCall) bool {
	if os.Getenv("LIVE904_WITNESS") == "" {
		return false
	}
	previous := r.ObserveWrite
	lastCall := 0
	r.ObserveWrite = func(target vm.LiveObject, key string, value vm.LiveValue) {
		if previous != nil {
			previous(target, key, value)
		}
		// Envelope keys are boundaries too. The three fields still written as
		// `{}` (b, p, pd) are the ones the program could not fill, and the same
		// windowing that named `csc`'s APIs names theirs.
		if !liveDetectorCheckNames[key] && !liveEnvelopeKeys[key] {
			return
		}
		// Every API called since the previous check boundary, counted. The
		// window is attribution evidence, not a proof of which call belongs to
		// which check: anything running between two writes lands in the later
		// window.
		seen := map[string]int{}
		if calls != nil {
			for i := lastCall; i < len(*calls); i++ {
				seen[(*calls)[i].API]++
			}
			lastCall = len(*calls)
		}
		names := make([]string, 0, len(seen))
		for api := range seen {
			names = append(names, api)
		}
		sort.Slice(names, func(a, b int) bool {
			if seen[names[a]] != seen[names[b]] {
				return seen[names[a]] > seen[names[b]]
			}
			return names[a] < names[b]
		})
		if len(names) > 24 {
			names = names[:24]
		}
		step := -1
		if steps != nil {
			step = steps()
		}
		liveDetectorWitnessN++
		liveDetectorWrites = append(liveDetectorWrites, liveDetectorWrite{
			Check: key, Sequence: liveDetectorWitnessN, Step: step,
			HostCall: lastCall, Value: vm.LiveDescribeValue(value, 2), APIs: names})
	}
	vm.SetObserveWrite(r.ObserveWrite)
	return true
}

// liveDetectorWitnessReport groups the observed writes by check name.
func liveDetectorWitnessReport() map[string]any {
	if len(liveDetectorWrites) == 0 {
		return nil
	}
	byCheck := map[string][]liveDetectorWrite{}
	for _, write := range liveDetectorWrites {
		byCheck[write.Check] = append(byCheck[write.Check], write)
	}
	return map[string]any{
		"writes": liveDetectorWrites, "by_check": byCheck,
		"distinct_checks": len(byCheck),
		"limitation": "The API list for a check is every host API called since the PREVIOUS " +
			"check's write, so it includes anything else that ran in that window. It is " +
			"attribution evidence, not a proof of ownership. A check that calls no host API " +
			"reports an empty list, which is itself informative.",
	}
}
