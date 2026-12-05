package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func traceFrame(input, reference, directory, out, at string, frameID, entry int) error {
	source, err := os.ReadFile(input)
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
	ex, err := vm.ExtractLiveScript(string(source), when, 147)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	var profile vm.LiveReadProfile
	if err = json.Unmarshal(b, &profile); err != nil {
		return err
	}
	if _, err = vm.VerifyLiveTrace(ex, profile, nil); err != nil {
		return err
	}
	if frameID <= 0 && entry <= 0 {
		return fmt.Errorf("choose -frame or -frame-entry")
	}
	files, err := filepath.Glob(filepath.Join(directory, "checkpoint-*.json"))
	if err != nil {
		return err
	}
	sort.Strings(files)
	wanted := map[int]bool{}
	if frameID > 0 {
		wanted[frameID] = true
	}
	steps := []vm.LiveTraceStep{}
	frames := []json.RawMessage{}
	lineage := []map[string]any{}
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var chunk struct {
			Handlers []string
			Steps    []vm.LiveTraceStep
			Frames   []json.RawMessage
			Derived  []derivedHandler `json:"derived_handlers"`
		}
		if err = json.Unmarshal(b, &chunk); err != nil {
			return err
		}
		for _, pair := range chunk.Derived {
			if err = validateDerivedHandler(ex, pair); err != nil {
				return err
			}
		}
		for _, raw := range chunk.Frames {
			var frame struct {
				ID      int
				EntryPC int `json:"entry_pc"`
			}
			if err = json.Unmarshal(raw, &frame); err != nil {
				return err
			}
			if frame.EntryPC == entry && entry > 0 {
				wanted[frame.ID] = true
			}
			if wanted[frame.ID] {
				frames = append(frames, raw)
			}
		}
		count := 0
		for _, s := range chunk.Steps {
			if !wanted[s.FrameID] {
				continue
			}
			if s.HandlerID < 0 || s.HandlerID >= len(chunk.Handlers) {
				return fmt.Errorf("missing selected handler")
			}
			s.Handler = chunk.Handlers[s.HandlerID]
			steps = append(steps, s)
			count++
		}
		if count > 0 {
			lineage = append(lineage, map[string]any{"file": filepath.Base(path), "sha256": digest(b), "selected_steps": count})
		}
	}
	if len(steps) == 0 {
		return fmt.Errorf("no observed instructions for selected frame")
	}
	sort.Slice(steps, func(i, j int) bool { return steps[i].Sequence < steps[j].Sequence })
	r, err := vm.VerifyLiveTrace(ex, profile, steps)
	if err != nil {
		return err
	}
	type row struct {
		Sequence, FrameID, ScopeID int
		Instruction                vm.LiveInstruction
		OriginalHandler            string
		Reads                      []vm.LiveTraceRead
		NextPC                     int
		HandlerThrew               bool
	}
	rows := []row{}
	for i, in := range r.Instructions {
		s := steps[i]
		rows = append(rows, row{s.Sequence, s.FrameID, s.ScopeID, in, ex.Handlers[in.Opcode], s.Reads, s.NextPC, s.HandlerThrew})
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "frame-instructions.json"), rows); err != nil {
		return err
	}
	var readable, unique strings.Builder
	seenShapes := map[string]bool{}
	for _, row := range rows {
		operands := []string{}
		var shape strings.Builder
		fmt.Fprintf(&shape, "%d:%d|", row.Instruction.PC, row.Instruction.Opcode)
		for i, read := range row.Instruction.Reads {
			fmt.Fprintf(&shape, "%s:%d:%s|", read.Kind, row.Reads[i].PC, read.Operand.Text)
			text := read.Kind + ":" + read.Operand.Text
			if o := row.Reads[i].Observed; o != nil {
				switch o.Type {
				case "object", "function", "string":
					text += fmt.Sprintf("[%s#%d]", o.Type, o.ID)
				default:
					text += "[" + o.Type + "]"
				}
			}
			operands = append(operands, text)
		}
		text := fmt.Sprintf("PC %d h%d -> %d\n  %s\n  %s\n", row.Instruction.PC, row.Instruction.Opcode, row.NextPC, row.OriginalHandler, strings.Join(operands, ", "))
		readable.WriteString(text)
		if !seenShapes[shape.String()] {
			seenShapes[shape.String()] = true
			unique.WriteString(text)
		}
	}
	if err = os.WriteFile(filepath.Join(out, "frame-source.txt"), []byte(readable.String()), 0600); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "frame-unique-source.txt"), []byte(unique.String()), 0600); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "frames.json"), frames); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{"source_sha256": digest(source), "steps": r.Steps, "reads": r.Reads, "issues": r.Issues, "frames": frames, "chunks": lineage, "limitation": "Observed instructions for selected runtime frame instances only; handler bodies and symbolic/runtime operands are preserved without claiming complete decompilation."})
}
