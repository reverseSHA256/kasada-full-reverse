package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func livePlanInventory(reference, out string) error {
	b, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	var original struct {
		Handlers []struct {
			Opcode int
			Source string
		}
	}
	if err = json.Unmarshal(b, &original); err != nil {
		return err
	}
	counts := map[string]int{}
	missing := []map[string]any{}
	seen := map[int]bool{}
	for _, h := range original.Handlers {
		if seen[h.Opcode] {
			return fmt.Errorf("repeated original handler identity")
		}
		seen[h.Opcode] = true
		_, p := vm.CompileLivePrimitive(h.Source)
		_, e := vm.CompileLiveEffects(h.Source)
		_, c := vm.CompileLiveControl(h.Source)
		_, call := vm.CompileLiveCalls(h.Source)
		_, closure := vm.CompileLiveClosure(h.Source)
		_, enumeration := vm.CompileLiveEnumeration(h.Source)
		matches := 0
		for name, ok := range map[string]bool{"primitive": p, "effects_with_host": e, "control_plain_frames": c, "calls_with_host": call, "closures_with_host": closure, "enumeration_with_host": enumeration} {
			if ok {
				counts[name]++
				matches++
			}
		}
		if matches > 1 {
			return fmt.Errorf("overlapping plans for original handler %d", h.Opcode)
		}
		if matches == 0 {
			missing = append(missing, map[string]any{"opcode": h.Opcode, "sha256": digest([]byte(h.Source)), "source": h.Source})
		}
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "handler-plan-inventory.json"), map[string]any{"reference_sha256": digest(b), "handler_slots": len(original.Handlers), "plan_counts": counts, "without_plan": missing, "limitation": "Plan coverage is not full execution coverage. Plans require actual object/coercion/constructor/function/enumeration hosts; control and closure plans model ordinary VM records. Browser APIs, full object semantics, mutable dispatch and application integration are unfinished."})
}
