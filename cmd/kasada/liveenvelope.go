package main

// Envelope field observation.
//
// The 904 program declares a 19-key fingerprint envelope
// (a an ap b c cd ch e f fs h i ns p pd s t v w) and fills it field by field.
// The step log cannot show what lands in it, because it records every
// non-primitive operand as the literal string "object". Three rounds of
// reasoning about which promises never settle failed to say which fields end up
// degraded, so this answers the direct question instead: for each envelope key,
// what value was actually written?
//
// Driven by LIVE904_ENVELOPE=1 so the gate is unaffected when it is off.
import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveEnvelopeKeys are the 19 keys read off the bytecode.
var liveEnvelopeKeys = map[string]bool{
	"a": true, "an": true, "ap": true, "b": true, "c": true, "cd": true,
	"ch": true, "e": true, "f": true, "fs": true, "h": true, "i": true,
	"ns": true, "p": true, "pd": true, "s": true, "t": true, "v": true,
	"w": true,
}

// Writes are grouped BY RECEIVING OBJECT, not by key. Keys like "a", "b" and
// "e" are ordinary property names any object may carry, so an audit keyed on
// the name alone cannot tell a fingerprint field from an unrelated object's
// property — an earlier audit built that way reported fields as degraded that
// were very likely other objects' properties. The envelope is identified as the
// object that accumulates the most DISTINCT envelope keys, which no unrelated
// object does.
type liveEnvelopeTarget struct {
	writes map[string][]string
	order  int
}

var (
	liveEnvelopeTargets = map[vm.LiveObject]*liveEnvelopeTarget{}
	liveEnvelopeSeq     int
)

// installLiveEnvelopeObserver wires the realm's write hook when enabled.
func installLiveEnvelopeObserver(r *vm.LiveCoreRealm) bool {
	if os.Getenv("LIVE904_ENVELOPE") == "" {
		return false
	}
	r.ObserveWrite = func(target vm.LiveObject, key string, value vm.LiveValue) {
		if !liveEnvelopeKeys[key] || target == nil {
			return
		}
		held, ok := liveEnvelopeTargets[target]
		if !ok {
			liveEnvelopeSeq++
			held = &liveEnvelopeTarget{writes: map[string][]string{}, order: liveEnvelopeSeq}
			liveEnvelopeTargets[target] = held
		}
		// The Go TYPE of the written value, not just its rendering.
		//
		// This exists because `b`, `p` and `pd` have been reported as empty
		// objects (`{}`) all along and read as "those collectors produced
		// nothing". LiveDescribeValue renders a pending promise with no own
		// enumerable properties exactly like an empty object, so the rendering
		// cannot tell the two apart. The type can.
		rendered := vm.LiveDescribeValue(value, 3)
		if value.Object != nil {
			if _, isPromise := value.Object.(*vm.LivePromise); isPromise {
				pending, reactions := value.Object.(*vm.LivePromise).LivePromisePending()
				state := "settled"
				if pending {
					state = "pending"
				}
				rendered += fmt.Sprintf("  <Promise %s, %d reactions>", state, reactions)
			} else {
				rendered += fmt.Sprintf("  <%T>", value.Object)
			}
		}
		held.writes[key] = append(held.writes[key], rendered)
	}
	vm.SetObserveWrite(r.ObserveWrite)
	return true
}

// liveEnvelopeReport finds the object that accumulated the most distinct
// envelope keys — the envelope — and reports only its fields. Every other
// receiver is summarised by count, so a near-miss is visible rather than hidden.
func liveEnvelopeReport() map[string]any {
	if len(liveEnvelopeTargets) == 0 {
		return nil
	}
	// Rank by envelope keys holding a NON-FUNCTION value. The object that first
	// takes all 19 keys is the collector dispatch table, where every value is a
	// function; the filled envelope is the one holding results. Ranking by key
	// count alone picks the table and reports it as fully populated.
	valued := func(held *liveEnvelopeTarget) int {
		n := 0
		for _, writes := range held.writes {
			if writes[len(writes)-1] != "function" {
				n++
			}
		}
		return n
	}
	var best *liveEnvelopeTarget
	others := 0
	for _, held := range liveEnvelopeTargets {
		if best == nil || valued(held) > valued(best) ||
			(valued(held) == valued(best) && len(held.writes) > len(best.writes)) ||
			(valued(held) == valued(best) && len(held.writes) == len(best.writes) &&
				held.order < best.order) {
			best = held
		}
	}
	for _, held := range liveEnvelopeTargets {
		if held != best {
			others++
		}
	}
	fields := map[string]any{}
	real, degraded := []string{}, []string{}
	for key, writes := range best.writes {
		last := writes[len(writes)-1]
		fields[key] = map[string]any{"writes": len(writes), "last": last}
		// A field holding an empty object, a bare scalar, undefined or NaN did
		// not collect anything; this is a heuristic label, not a verdict.
		switch {
		case last == "{}" || last == "undefined" || last == "null" ||
			last == "0" || last == "NaN" || last == "function" ||
			strings.Contains(last, "undefined") || strings.Contains(last, "NaN"):
			degraded = append(degraded, key)
		default:
			real = append(real, key)
		}
	}
	missing := []string{}
	for key := range liveEnvelopeKeys {
		if _, ok := best.writes[key]; !ok {
			missing = append(missing, key)
		}
	}
	sort.Strings(real)
	sort.Strings(degraded)
	sort.Strings(missing)
	// Every receiver holding several envelope keys is reported, not only the
	// winner. Two earlier audits picked the wrong object confidently; listing
	// the runners-up makes a misidentification visible in the output instead of
	// needing a third retraction.
	type candidate struct {
		held *liveEnvelopeTarget
		n    int
	}
	candidates := []candidate{}
	for _, held := range liveEnvelopeTargets {
		if len(held.writes) >= 4 {
			candidates = append(candidates, candidate{held: held, n: valued(held)})
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].n != candidates[j].n {
			return candidates[i].n > candidates[j].n
		}
		return candidates[i].held.order < candidates[j].held.order
	})
	rivals := []map[string]any{}
	for i, c := range candidates {
		if i >= 6 {
			break
		}
		keys := make([]string, 0, len(c.held.writes))
		sample := map[string]string{}
		for key, writes := range c.held.writes {
			keys = append(keys, key)
			last := writes[len(writes)-1]
			if len(last) > 70 {
				last = last[:70]
			}
			sample[key] = last
		}
		sort.Strings(keys)
		rivals = append(rivals, map[string]any{"order": c.held.order,
			"keys": keys, "valued": c.n, "sample": sample})
	}
	return map[string]any{
		"candidates":         rivals,
		"envelope_keys_seen": len(best.writes), "valued_keys": valued(best), "fields": fields,
		"looks_real": real, "looks_degraded": degraded, "never_written": missing,
		"other_receivers_with_envelope_key_names": others,
		"limitation": "The envelope is identified as the receiver accumulating the most " +
			"distinct envelope keys. looks_real/looks_degraded are heuristics on the rendered " +
			"value, not verdicts. Getters are reported as accessors, never invoked.",
	}
}

// liveWindowIdentityWrites records, for every write of a property named
// "window", WHICH window object was stored: the page realm's global, the second
// realm's (iframe contentWindow) global, or neither.
//
// This exists to settle one specific ambiguity. After the /tl request options
// are assembled the program evaluates
// `if (typeof options.window.KPSDK === "undefined") { ... } else { return }`
// and returns, because KPSDK exists. Whether that is correct depends entirely
// on which window the options carry: the page window legitimately has KPSDK (the
// real /fp page sets it), while a real iframe's contentWindow does not. The step
// log records only "object" for the stored value, so it cannot tell them apart.
var liveWindowIdentityWrites []string

// installLiveWindowIdentityObserver tags writes of "window" with the identity
// of the stored object. Enabled by the same LIVE904_ENVELOPE switch.
func installLiveWindowIdentityObserver(r *vm.LiveCoreRealm, clean vm.LiveValue) {
	if os.Getenv("LIVE904_ENVELOPE") == "" {
		return
	}
	page := r.Global
	previous := r.ObserveWrite
	r.ObserveWrite = func(target vm.LiveObject, key string, value vm.LiveValue) {
		if previous != nil {
			previous(target, key, value)
		}
		if key != "window" || value.Object == nil {
			return
		}
		which := "other"
		switch value.Object {
		case page:
			which = "PAGE-global"
		case clean.Object:
			which = "CLEAN-realm-global(iframe contentWindow)"
		}
		liveWindowIdentityWrites = append(liveWindowIdentityWrites, which)
	}
	vm.SetObserveWrite(r.ObserveWrite)
}

// liveWindowIdentityReport summarises those writes.
func liveWindowIdentityReport() map[string]any {
	if len(liveWindowIdentityWrites) == 0 {
		return nil
	}
	counts := map[string]int{}
	for _, which := range liveWindowIdentityWrites {
		counts[which]++
	}
	return map[string]any{"writes": len(liveWindowIdentityWrites), "by_identity": counts,
		"sequence": liveWindowIdentityWrites,
		"question": "Which window do the /tl request options carry? The page global has " +
			"KPSDK and a real iframe contentWindow does not, and the guard at step 303,581 " +
			"returns when KPSDK is present.",
	}
}
