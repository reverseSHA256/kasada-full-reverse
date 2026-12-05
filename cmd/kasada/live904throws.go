package main

// Throw attribution for the real 904 program. Every failing fingerprint field
// in the SDK's own error report is a caught TypeError, and the message alone
// names the property but not the expression that produced the undefined base.
// This walks the recorded pure-Go steps and, for each thrown step, keeps the
// string operands read just before it: those strings are the property path the
// program walked, so the missing host surface is read off the real bytecode
// instead of guessed at. No JavaScript is evaluated and no browser is driven.
import (
	"fmt"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// live904ThrowWindow is how many preceding steps contribute path strings. The
// program reads each property key as its own operand, so a handful of steps
// already covers a whole member chain.
//
// Widened from 72 to 320 for a measured reason: at 72 the chain for the `csc`
// check's throw ("Cannot read properties of undefined (reading 'test')") was
// entirely telemetry-assembly strings, because the undefined base was read
// well before the throw. The window is a diagnostic reach, not a semantic
// value, and a longer one only lengthens the reported path.
const live904ThrowWindow = 320

type live904Throw struct {
	Sequence int      `json:"sequence"`
	PC       int      `json:"pc"`
	Opcode   int      `json:"opcode"`
	Message  string   `json:"message"`
	Path     []string `json:"path"`
}

// live904Throws groups the caught throws by message so the report names each
// distinct missing surface once, with the paths that reached it.
func live904Throws(recorded []*vm.LiveKernelStep, message func(error) string) map[string]any {
	strings904 := func(step *vm.LiveKernelStep) []string {
		out := []string{}
		for _, read := range step.Reads {
			if read.Value.Object != nil || read.Value.Symbol != nil ||
				read.Value.Primitive.Kind != vm.KindString {
				continue
			}
			// Property keys are short. Long operands are payload data (base64
			// media probes, decoded reports) and only bury the chain.
			if text := read.Value.Primitive.Str; len(text) <= 48 {
				out = append(out, text)
			}
		}
		return out
	}
	throws := []live904Throw{}
	for index, step := range recorded {
		if step.Error == nil {
			continue
		}
		from := index - live904ThrowWindow
		if from < 0 {
			from = 0
		}
		path := []string{}
		for back := from; back <= index && back < len(recorded); back++ {
			path = append(path, strings904(recorded[back])...)
		}
		throws = append(throws, live904Throw{Sequence: index, PC: int(step.PC.Primitive.Num),
			Opcode: int(step.Opcode.Primitive.Num), Message: message(step.Error), Path: path})
	}
	// One entry per distinct thrown message: that is one missing host surface.
	grouped := map[string]any{}
	order := []string{}
	for _, t := range throws {
		key := t.Message
		if _, seen := grouped[key]; !seen {
			order = append(order, key)
			grouped[key] = []any{}
		}
		grouped[key] = append(grouped[key].([]any), map[string]any{
			"sequence": t.Sequence, "pc": t.PC, "opcode": t.Opcode,
			"path": strings.Join(t.Path, " "),
		})
	}
	summary := []any{}
	for _, key := range order {
		cases := grouped[key].([]any)
		first := cases[0].(map[string]any)
		summary = append(summary, map[string]any{
			"message": key, "count": len(cases),
			"first_sequence": first["sequence"], "first_path": first["path"],
		})
	}
	return map[string]any{
		"throws": len(throws), "distinct": len(order),
		"summary": summary, "by_message": grouped,
		"limitation": fmt.Sprintf("Path strings are the string operands read in the %d steps "+
			"before the throw, in program order; they are evidence of the member chain, "+
			"not a parsed expression.", live904ThrowWindow),
	}
}

// live904TimerLimit bounds the async continuation on BOTH sides: the Node
// oracle's driveTimers and the Go bootstrapTimerQueue.Run take the same cap, so
// the two step logs stay comparable. The synchronous sweep leaves 18 timers
// pending and each callback can schedule more, so the cap is generous rather
// than tight; it is a resource bound, not a semantic one.
// MEASURED not to matter for reach: raising this to 400,000 (6.7x the virtual
// time, about 27 minutes) produced 680,000 more steps of idle heartbeat and not
// one additional request or milestone. The run is NOT cap-bound, so the budget
// stays small to keep runs fast and comparable.
const live904TimerLimit = 60000

// errorWireOrEmpty renders an async-phase error with the same wire the step log
// uses, so a timer-loop failure is reported in the comparable form rather than
// as a bare Go string.
func errorWireOrEmpty(err error, wire func(error) string) string {
	if err == nil {
		return ""
	}
	return wire(err)
}

// liveNullishMetadataSummary counts the VM metadata reads that hit a nullish
// base, by Go call site. The step log cannot name which read threw, because the
// host code around it is not in the log.
func liveNullishMetadataSummary() map[string]int {
	sites := map[string]int{}
	for _, site := range vm.LiveNullishMetadataSites {
		sites[site]++
	}
	return sites
}
