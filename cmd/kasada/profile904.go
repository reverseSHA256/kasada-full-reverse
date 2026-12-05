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

// profileLive904 turns the ORIGINAL 904 reader observations into the Go read
// profile and then disassembles the 904 program with it. Handler identity is
// bound by SHA-256 of the exact decoded handler source, so a profile can never
// be applied to a different handler set.
func profileLive904(input, reference, out, at string, delayedKey uint16) error {
	b, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	var oracle struct {
		HandlerCount int `json:"handler_count"`
		Handlers     []struct {
			Opcode int    `json:"opcode"`
			Source string `json:"source"`
		} `json:"handlers"`
		ReaderProbes []struct {
			Opcode    int                    `json:"opcode"`
			Mode      int                    `json:"mode"`
			Reads     []string               `json:"reads"`
			Effects   []vm.LiveHandlerEffect `json:"effects"`
			Completed bool                   `json:"completed"`
		} `json:"reader_probes"`
	}
	if err = json.Unmarshal(b, &oracle); err != nil {
		return err
	}
	src, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	when := time.Now()
	if at != "" {
		if when, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return err
		}
	}
	ex, err := vm.ExtractLive904Script(string(src), when, delayedKey)
	if err != nil {
		return err
	}
	if len(oracle.Handlers) != len(ex.Handlers) {
		return fmt.Errorf("oracle has %d handlers, Go extraction %d", len(oracle.Handlers), len(ex.Handlers))
	}
	p := vm.LiveReadProfile{SourceSHA256: digest(src), ReferenceSHA256: digest(b), Handlers: make([]vm.LiveHandlerReads, len(ex.Handlers))}
	for _, h := range oracle.Handlers {
		if h.Opcode < 0 || h.Opcode >= len(p.Handlers) {
			return fmt.Errorf("invalid original handler index %d", h.Opcode)
		}
		if h.Source != ex.Handlers[h.Opcode] {
			return fmt.Errorf("handler %d source differs between oracle and Go extraction", h.Opcode)
		}
		p.Handlers[h.Opcode].SHA256 = digest([]byte(h.Source))
	}
	seen := map[int]bool{}
	for _, probe := range oracle.ReaderProbes {
		if !probe.Completed {
			continue
		}
		if probe.Opcode < 0 || probe.Opcode >= len(p.Handlers) {
			return fmt.Errorf("invalid probe opcode %d", probe.Opcode)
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
		return fmt.Errorf("missing complete original read observations: %d of %d handlers", len(seen), len(p.Handlers))
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "read-profile-904.json"), p); err != nil {
		return err
	}
	ins, decodeErr := vm.DisassembleLive(ex, p)
	if err = writeJSON(filepath.Join(out, "initial-disassembly-904.json"), ins); err != nil {
		return err
	}
	// Read-shape census: how many handler slots consume each operand pattern.
	shapes := map[string]int{}
	for _, h := range p.Handlers {
		shapes[fmt.Sprint(h.Reads)]++
	}
	manifest := map[string]any{
		"source_sha256": digest(src), "reference_sha256": digest(b),
		"at_ms": when.UnixMilli(), "delayed_key": delayedKey,
		"program_words": len(ex.Program.Ints), "handlers": len(ex.Handlers),
		"instructions": len(ins), "last_end": 0, "read_shapes": shapes,
		"limitations": []string{
			"Operand plans were observed on controlled handler inputs, not every exception or reentrancy path.",
			"This disassembly assumes the initial identity dispatch order; the 904 pool hands the live identity array to the bytecode, so runtime permutation needs separate validation.",
		},
	}
	if len(ins) > 0 {
		manifest["last_end"] = ins[len(ins)-1].End
	}
	if decodeErr != nil {
		manifest["decode_error"] = decodeErr.Error()
	}
	return writeJSON(filepath.Join(out, "disassembly-status-904.json"), manifest)
}
