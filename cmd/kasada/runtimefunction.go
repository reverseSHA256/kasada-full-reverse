package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func exportRuntimeFunction(directory, out string, id int) error {
	if id <= 0 {
		return fmt.Errorf("choose a positive -function identity from this capture")
	}
	files, err := filepath.Glob(filepath.Join(directory, "checkpoint-*.json"))
	if err != nil {
		return err
	}
	sort.Strings(files)
	pool := [][]uint16{}
	links := map[int]int{}
	lineage := []map[string]any{}
	observedFrames := []map[string]any{}
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var chunk struct {
			Base      int        `json:"function_source_base"`
			Sources   [][]uint16 `json:"function_sources"`
			Functions []struct {
				ID       int
				SourceID int `json:"source_id"`
			}
			Frames []struct {
				ID             int
				EntryPC        int `json:"entry_pc"`
				ScopeID        int `json:"scope_id"`
				Callee, Parent *vm.LiveObservedValue
			}
		}
		if err = json.Unmarshal(b, &chunk); err != nil {
			return err
		}
		if chunk.Base != len(pool) {
			return fmt.Errorf("function source-pool discontinuity")
		}
		pool = append(pool, chunk.Sources...)
		for _, f := range chunk.Functions {
			if f.SourceID < 0 || f.SourceID >= len(pool) {
				return fmt.Errorf("invalid runtime source identity")
			}
			if old, ok := links[f.ID]; ok && old != f.SourceID {
				return fmt.Errorf("runtime function source changed")
			}
			links[f.ID] = f.SourceID
		}
		for _, frame := range chunk.Frames {
			if frame.Callee != nil && frame.Callee.Type == "function" && frame.Callee.ID == id {
				observedFrames = append(observedFrames, map[string]any{"frame_id": frame.ID, "entry_pc": frame.EntryPC, "scope_id": frame.ScopeID, "parent": frame.Parent})
			}
		}
		lineage = append(lineage, map[string]any{"file": filepath.Base(path), "sha256": digest(b)})
	}
	sid, ok := links[id]
	if !ok {
		return fmt.Errorf("runtime function identity not captured")
	}
	source := vm.UTF16String(pool[sid])
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "original-source-units.json"), pool[sid]); err != nil {
		return err
	}
	report := map[string]any{"function_id": id, "source_id": sid, "source_sha256": digest([]byte(source)), "source_utf16_units": len(pool[sid]), "chunks": lineage, "authority": "captured intrinsic Function.prototype.toString result; native placeholders contain no recoverable implementation"}
	report["observed_vm_frames"] = observedFrames
	if strings.Contains(source, "[native code]") {
		report["classification"] = "native-or-bound-or-proxy-placeholder"
		report["preprocessing"] = "not applicable: placeholder is not an available JavaScript implementation"
		return writeJSON(filepath.Join(out, "manifest.json"), report)
	}
	wrapped := []byte("(" + source + ");\n")
	name := fmt.Sprintf("function-%d.js", id)
	if err = os.WriteFile(filepath.Join(out, name), wrapped, 0600); err != nil {
		return err
	}
	report["wrapped_sha256"] = digest(wrapped)
	report["file"] = name
	report["classification"] = "javascript-source"
	report["preprocessing"] = "pending mandatory Webcrack then REstringer"
	return writeJSON(filepath.Join(out, "manifest.json"), report)
}

// Locate the actual dynamic compiler input containing a captured function's
// exact toString text. Keep UTF-16 and wrapper identities separate.
func exportRuntimeModule(directory, functionUnits, out string) error {
	b, err := os.ReadFile(functionUnits)
	if err != nil {
		return err
	}
	var units []uint16
	if err = json.Unmarshal(b, &units); err != nil {
		return err
	}
	needle := vm.UTF16String(units)
	files, err := filepath.Glob(filepath.Join(directory, "checkpoint-*.json"))
	if err != nil {
		return err
	}
	sort.Strings(files)
	cursor := 0
	found := []map[string]any{}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var chunk struct {
			Base    int `json:"string_base"`
			Strings [][]uint16
		}
		if err = json.Unmarshal(b, &chunk); err != nil {
			return err
		}
		if chunk.Base != cursor {
			return fmt.Errorf("runtime string-pool discontinuity")
		}
		for i, u := range chunk.Strings {
			source := vm.UTF16String(u)
			if !strings.Contains(source, needle) {
				continue
			}
			id := cursor + i
			name := fmt.Sprintf("module-%d.js", id)
			wrapped := []byte("function recoveredRuntimeModule(){\n" + source + "\n}\n")
			if err = os.WriteFile(filepath.Join(out, name), wrapped, 0600); err != nil {
				return err
			}
			if err = writeJSON(filepath.Join(out, fmt.Sprintf("module-%d.units.json", id)), u); err != nil {
				return err
			}
			found = append(found, map[string]any{"string_id": id, "file": name, "original_sha256": digest([]byte(source)), "wrapped_sha256": digest(wrapped), "utf16_units": len(u), "chunk": filepath.Base(path), "chunk_sha256": digest(b)})
		}
		cursor += len(chunk.Strings)
	}
	if err = writeJSON(filepath.Join(out, "manifest.json"), map[string]any{"matches": found, "needle_sha256": digest([]byte(needle)), "preprocessing": "pending mandatory Webcrack then REstringer on each wrapped module", "authority": "exact captured runtime source substring; wrapper preserves dynamic Function-body parsing context"}); err != nil {
		return err
	}
	if len(found) == 0 {
		return fmt.Errorf("no captured compiler input contains this exact function source")
	}
	return nil
}
