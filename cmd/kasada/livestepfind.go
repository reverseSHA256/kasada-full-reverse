package main

// Find where the program touches a value.
//
// Guessing PCs from older notes does not work across builds: CLAUDE.md records
// the /tl body assembly at PCs 115652/172816/119034, and all three execute
// ZERO times in the 904 run — which could mean the program never reaches
// assembly, or that 904 assembles at different PCs. Neither can be told apart
// by checking a PC from a different build.
//
// So instead of guessing addresses, this searches the EXECUTION for a value.
// Given a string, it reports every recorded step whose operand reads contain
// it, with the PC, the opcode and the surrounding reads. That answers "where
// does this program touch the /tl path" directly, and it is build-independent.
//
// Driven by LIVE904_FIND=<substring>[,<substring>...].
import (
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveStepFindTargets parses the env setting.
func liveStepFindTargets() []string {
	setting := strings.TrimSpace(os.Getenv("LIVE904_FIND"))
	if setting == "" {
		return nil
	}
	out := []string{}
	for _, part := range strings.Split(setting, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// liveStepFind reports every step whose operand reads contain one of the
// targets. Only string operands are matched, because that is what an endpoint
// path, a header name or a method name arrives as.
//
// A cap keeps a common substring from dumping the whole run; the report says
// how many matches were found so a truncated result is visible rather than
// mistaken for the whole answer.
func liveStepFind(recorded []*vm.LiveKernelStep, describe func(vm.LiveValue) any) map[string]any {
	targets := liveStepFindTargets()
	if len(targets) == 0 {
		return nil
	}
	const cap = 400
	hits := map[string][]any{}
	counts := map[string]int{}
	// LIVE904_WINDOW, when set, BOUNDS the search as well as the dump.
	//
	// Without this the two instruments did not compose and the cap became a
	// trap: searching for `postMessage` reported 14,884 matches but kept only
	// the first 400, all of them early, which reads exactly like "none in the
	// region I care about". The counts are still over the whole recording, so
	// a bounded search cannot hide the true total.
	windowFrom, windowTo, bounded := liveStepWindowRange()
	for index, step := range recorded {
		if bounded && (index < windowFrom || index > windowTo) {
			continue
		}
		for _, read := range step.Reads {
			if read.Value.Object != nil || read.Value.Symbol != nil {
				continue
			}
			// Strings match by substring, as before. NUMBERS match exactly, which
			// is what makes a SCOPE SLOT findable: slot indices arrive as numeric
			// operands (the window dump prints them, e.g. `4769 object`), and the
			// string-only filter silently skipped every one of them — searching
			// for slot 4769 reported zero hits while the slot is read all over the
			// run. Needed to answer "which closure holds promise C's resolve",
			// which is a slot-provenance question (remaining.md §7a).
			var text string
			switch read.Value.Primitive.Kind {
			case vm.KindString:
				text = read.Value.Primitive.Str
			case vm.KindNumber:
				text = liveStepFindNumber(read.Value.Primitive.Num)
			default:
				continue
			}
			for _, target := range targets {
				if read.Value.Primitive.Kind == vm.KindNumber {
					// Exact, not substring: slot 47 must not match 4769.
					if text != target {
						continue
					}
				} else if !strings.Contains(text, target) {
					continue
				}
				counts[target]++
				if len(hits[target]) >= cap {
					continue
				}
				// The whole step's reads, so the match has context: an endpoint
				// string alone does not say what was done with it.
				reads := []any{}
				for _, r := range step.Reads {
					value := describe(r.Value)
					if s, ok := value.(string); ok && len(s) > 60 {
						value = s[:60]
					}
					reads = append(reads, map[string]any{"kind": r.Kind, "value": value})
				}
				source := step.Source
				if len(source) > 70 {
					source = source[:70]
				}
				hits[target] = append(hits[target], map[string]any{
					"step": index, "pc": describe(step.PC), "opcode": describe(step.Opcode),
					"source": source, "reads": reads,
				})
			}
		}
	}
	return map[string]any{
		"targets": targets, "match_counts": counts, "hits": hits,
		"window_bounded": bounded, "window_from": windowFrom, "window_to": windowTo,
		"limitation": "Only STRING operands are matched, and only steps the run RECORDED " +
			"(traceCap). At most 400 hits are kept per target; match_counts reports the true " +
			"total so a truncated list is visible. A value the program builds by concatenation " +
			"is matched at the step where the whole string first appears as an operand.",
	}
}

// liveStepFindNumber renders a numeric operand the way a slot index is written,
// so an integer-valued double prints as "4769" rather than "4769.000000".
// Non-integers keep full precision, which keeps a search for a measured
// fractional value (a devicePixelRatio, an audio sample) possible.
func liveStepFindNumber(n float64) string {
	if n == math.Trunc(n) && !math.IsInf(n, 0) && math.Abs(n) < 1e15 {
		return strconv.FormatInt(int64(n), 10)
	}
	return strconv.FormatFloat(n, 'g', -1, 64)
}
