package main

// Operand dump for a step window.
//
// The flagging check was localised to steps 85,102-85,204 by the `verdict`
// instrument (remaining.md §2.23a), and the executed bytecode there was read
// off the trace: a property walk, a read from the realm's global slot, a
// `new Array`, a two-iteration loop, a CALL, then in the callee an addition, a
// `<` comparison and a conditional branch. That is a numeric threshold test.
//
// What the trace does NOT carry is the operand VALUES — it stores only
// (pc, opcode, 60-character source prefix), which is why the handler source
// turned out to be the generic CALL opcode rather than the check. The throw
// report does carry read values, but only for steps that threw, and this check
// does not throw.
//
// So this dumps every operand read, with its value, for an explicit step
// window. It is the smallest instrument that can answer "what is being
// compared".
//
// Driven by LIVE904_WINDOW=<from>-<to>, so a normal run is unaffected.
import (
	"os"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveStepWindowRange parses the env setting. An unparseable value is reported
// as absent rather than silently defaulting to a window that would dump the
// whole run.
func liveStepWindowRange() (from, to int, enabled bool) {
	setting := strings.TrimSpace(os.Getenv("LIVE904_WINDOW"))
	if setting == "" {
		return 0, 0, false
	}
	parts := strings.SplitN(setting, "-", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	first, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return 0, 0, false
	}
	second, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil || second < first {
		return 0, 0, false
	}
	return first, second, true
}

// liveStepWindowDump renders the recorded steps in the window with every
// operand read value, using the same wire the step comparison uses so a value
// here is directly comparable with the oracle's.
func liveStepWindowDump(recorded []*vm.LiveKernelStep, describe func(vm.LiveValue) any, detail func(vm.LiveValue) string) []any {
	from, to, enabled := liveStepWindowRange()
	if !enabled {
		return nil
	}
	out := []any{}
	for index, step := range recorded {
		if index < from || index > to {
			continue
		}
		reads := []any{}
		for _, read := range step.Reads {
			reads = append(reads, map[string]any{
				"kind": read.Kind, "value": describe(read.Value), "detail": detail(read.Value)})
		}
		source := ""
		if step.Source != "" {
			source = step.Source
			if len(source) > 90 {
				source = source[:90]
			}
		}
		out = append(out, map[string]any{
			"step": index, "pc": describe(step.PC), "opcode": describe(step.Opcode),
			"source": source, "reads": reads,
		})
	}
	return out
}
