package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func profileLive(input, reference, out, tracePath string) error {
	b, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	var oracle struct {
		Handlers []struct {
			Opcode int
			Source string
		}
		ReaderProbes []struct {
			Opcode    int
			Mode      int
			Reads     []string
			Effects   []vm.LiveHandlerEffect
			Completed bool
		} `json:"reader_probes"`
	}
	if err = json.Unmarshal(b, &oracle); err != nil {
		return err
	}
	src, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	p := vm.LiveReadProfile{SourceSHA256: digest(src), ReferenceSHA256: digest(b), Handlers: make([]vm.LiveHandlerReads, len(oracle.Handlers))}
	seen := map[int]bool{}
	for _, h := range oracle.Handlers {
		if h.Opcode < 0 || h.Opcode >= len(p.Handlers) {
			return fmt.Errorf("invalid original handler index")
		}
		p.Handlers[h.Opcode].SHA256 = digest([]byte(h.Source))
	}
	for _, probe := range oracle.ReaderProbes {
		if !probe.Completed {
			continue
		}
		if probe.Opcode < 0 || probe.Opcode >= len(p.Handlers) {
			return fmt.Errorf("invalid probe opcode")
		}
		h := &p.Handlers[probe.Opcode]
		if seen[probe.Opcode] && !reflect.DeepEqual(h.Reads, probe.Reads) {
			return fmt.Errorf("observed read-order ambiguity for opcode %d: %v vs %v", probe.Opcode, h.Reads, probe.Reads)
		}
		h.Reads = probe.Reads
		if probe.Mode == 0 {
			h.Effects = probe.Effects
		}
		seen[probe.Opcode] = true
	}
	if len(seen) != len(p.Handlers) {
		return fmt.Errorf("missing complete original read observations")
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "read-profile.json"), p); err != nil {
		return err
	}
	ex, err := vm.ExtractLiveScript(string(src), time.Now(), 147)
	if err != nil {
		return err
	}
	if tracePath != "" {
		b, err := os.ReadFile(tracePath)
		if err != nil {
			return err
		}
		var trace struct {
			Steps    []vm.LiveTraceStep
			Handlers []string
		}
		if err = json.Unmarshal(b, &trace); err != nil {
			return err
		}
		for i := range trace.Steps {
			step := &trace.Steps[i]
			if step.Handler == "" {
				if step.HandlerID < 0 || step.HandlerID >= len(trace.Handlers) {
					return fmt.Errorf("missing trace handler %d", step.HandlerID)
				}
				step.Handler = trace.Handlers[step.HandlerID]
			}
		}
		r, verifyErr := vm.VerifyLiveTrace(ex, p, trace.Steps)
		if err = writeJSON(filepath.Join(out, "trace-verification.json"), r); err != nil {
			return err
		}
		if err = writeJSON(filepath.Join(out, "trace-summary.json"), map[string]any{"steps": r.Steps, "reads": r.Reads, "dispatch_remaps": r.DispatchRemaps, "noncontiguous_reads": r.NoncontiguousReads, "partial_handlers": r.PartialHandlers, "issues": r.Issues, "trace_sha256": digest(b)}); err != nil {
			return err
		}
		return verifyErr
	}
	ins, decodeErr := vm.DisassembleLive(ex, p)
	if err = writeJSON(filepath.Join(out, "initial-disassembly.json"), ins); err != nil {
		return err
	}
	manifest := map[string]any{"instructions": len(ins), "last_end": 0, "limitations": []string{"Operand plans were observed on controlled handler inputs, not every possible exception/reentrancy path.", "This disassembly assumes initial dispatch ordering. Runtime permutations and full instruction semantics need separate validation."}}
	if len(ins) > 0 {
		manifest["last_end"] = ins[len(ins)-1].End
	}
	if decodeErr != nil {
		manifest["decode_error"] = decodeErr.Error()
	}
	if err = writeJSON(filepath.Join(out, "disassembly-status.json"), manifest); err != nil {
		return err
	}
	return decodeErr
}
