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

func extractLive(input, out, reference, at string, key uint16) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	when := time.Now()
	if at != "" {
		when, err = time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return err
		}
	}
	r, err := vm.ExtractLiveScript(string(b), when, key)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "extraction.json"), r); err != nil {
		return err
	}
	report := map[string]any{"source_sha256": digest(b), "original_words": r.OriginalWords, "program_words": len(r.Program.Ints), "table_units": len(vm.UTF16Units(*r.Program.StringTable)), "handlers": len(r.Handlers), "time_key": r.TimeKey, "implementation": "pure Go; no JavaScript runtime or subprocess"}
	if reference != "" {
		b, err := os.ReadFile(reference)
		if err != nil {
			return err
		}
		var oracle struct {
			Program  []int64
			Table    map[string]json.RawMessage
			Handlers []struct {
				Opcode int
				Source string
			}
		}
		if err = json.Unmarshal(b, &oracle); err != nil {
			return err
		}
		canonical, _ := json.Marshal(struct {
			Ints  []int64         `json:"ints"`
			Table json.RawMessage `json:"string_table"`
		}{oracle.Program, oracle.Table["b"]})
		var expected vm.Program
		if err = json.Unmarshal(canonical, &expected); err != nil {
			return err
		}
		mismatches := []int{}
		for _, h := range oracle.Handlers {
			if h.Opcode < 0 || h.Opcode >= len(r.Handlers) || r.Handlers[h.Opcode] != h.Source {
				mismatches = append(mismatches, h.Opcode)
			}
		}
		programMatch := reflect.DeepEqual(r.Program.Ints, oracle.Program)
		tableMatch := expected.StringTable != nil && *r.Program.StringTable == *expected.StringTable
		report["reference_sha256"] = digest(b)
		report["program_matches_original"] = programMatch
		report["table_matches_original"] = tableMatch
		report["handler_mismatches"] = mismatches
		report["reference_handlers"] = len(oracle.Handlers)
		if err = writeJSON(filepath.Join(out, "verification.json"), report); err != nil {
			return err
		}
		if !programMatch || !tableMatch || len(mismatches) > 0 || len(oracle.Handlers) != len(r.Handlers) {
			return fmt.Errorf("pure-Go live extraction differs from original reference; see verification.json")
		}
		return nil
	}
	return writeJSON(filepath.Join(out, "manifest.json"), report)
}
