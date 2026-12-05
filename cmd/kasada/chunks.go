package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// Verify completed instruction records without merging unbounded trace files.
// Missing sequence numbers remain explicit: nested calls can finish before the
// outer instruction, and forced browser termination can leave it unfinished.
func verifyChunks(input, reference, directory, out, at string, key uint16) error {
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
	ex, err := vm.ExtractLiveScript(string(source), when, key)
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
	files, err := filepath.Glob(filepath.Join(directory, "checkpoint-*.json"))
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no completed-step chunks found")
	}
	sort.Strings(files)
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	total := vm.LiveTraceVerification{Issues: []string{}}
	seen := []bool{}
	counts := map[int]int{}
	identities := map[int]bool{}
	type instructionKey struct{ PC, Opcode int }
	type coveredInstruction struct {
		Instruction vm.LiveInstruction `json:"instruction"`
		Count       int                `json:"count"`
		NextPCs     map[int]int        `json:"observed_next_pcs"`
	}
	covered := map[instructionKey]*coveredInstruction{}
	started, completed := 0, 0
	manifest := []map[string]any{}
	truncated := false
	values := liveValueAudit{Plans: map[int]vm.LivePrimitivePlan{}, Effects: map[int][]vm.LiveHandlerEffect{}, Issues: []string{}, PropertyEvents: []map[string]any{}}
	for i, h := range ex.Handlers {
		values.Effects[i] = profile.Handlers[i].Effects
		if p, ok := vm.CompileLivePrimitive(h); ok {
			values.Plans[i] = p
		}
	}
	for index, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var chunk struct {
			Steps            []vm.LiveTraceStep
			Handlers         []string
			Total            int `json:"total_steps"`
			Completed        int `json:"completed_total"`
			Index            int `json:"chunk_index"`
			Truncated        bool
			StringBase       int `json:"string_base"`
			Strings          [][]uint16
			Frames           []json.RawMessage
			NativeCalls      []json.RawMessage                `json:"native_calls"`
			DerivedHandlers  []derivedHandler                 `json:"derived_handlers"`
			NativeCallCount  int                              `json:"native_call_count"`
			NativeIntrinsics map[string]*vm.LiveObservedValue `json:"native_intrinsics"`
			BinaryCaptures   []json.RawMessage                `json:"binary_captures"`
		}
		if err = json.Unmarshal(b, &chunk); err != nil {
			return err
		}
		if chunk.Index != index+1 {
			return fmt.Errorf("chunk index %d; expected %d (old partial-step snapshots are unsupported)", chunk.Index, index+1)
		}
		if chunk.StringBase != len(values.Pool) {
			return fmt.Errorf("chunk %d string-pool discontinuity", chunk.Index)
		}
		values.Pool = append(values.Pool, chunk.Strings...)
		values.Frames = append(values.Frames, chunk.Frames...)
		values.NativeCalls = append(values.NativeCalls, chunk.NativeCalls...)
		values.NativeCallCount = chunk.NativeCallCount
		if p := chunk.NativeIntrinsics["apply"]; p != nil {
			if values.NativeApply != nil && values.NativeApply.ID != p.ID {
				return fmt.Errorf("native apply identity changed")
			}
			values.NativeApply = p
		}
		values.BinaryCaptures = append(values.BinaryCaptures, chunk.BinaryCaptures...)
		for _, pair := range chunk.DerivedHandlers {
			if err = validateDerivedHandler(ex, pair); err != nil {
				return err
			}
		}
		if chunk.Total < started || chunk.Total > 20000000 || chunk.Completed != completed+len(chunk.Steps) || chunk.Completed > chunk.Total {
			return fmt.Errorf("chunk %d has inconsistent completion counters", chunk.Index)
		}
		if len(seen) < chunk.Total {
			seen = append(seen, make([]bool, chunk.Total-len(seen))...)
		}
		for i := range chunk.Steps {
			s := &chunk.Steps[i]
			if s.Sequence < 0 || s.Sequence >= chunk.Total || seen[s.Sequence] {
				return fmt.Errorf("chunk %d has duplicate or out-of-range sequence %d", chunk.Index, s.Sequence)
			}
			seen[s.Sequence] = true
			if s.HandlerID < 0 || s.HandlerID >= len(chunk.Handlers) {
				return fmt.Errorf("chunk %d missing handler %d", chunk.Index, s.HandlerID)
			}
			s.Handler = chunk.Handlers[s.HandlerID]
			identities[s.HandlerID] = true
			counts[s.PC]++
		}
		r, verifyErr := vm.VerifyLiveTrace(ex, profile, chunk.Steps)
		if verifyErr != nil {
			_ = writeJSON(filepath.Join(out, "failed-chunk.json"), r)
			return verifyErr
		}
		for i, in := range r.Instructions {
			if err = values.observe(in.Opcode, ex.Handlers[in.Opcode], chunk.Steps[i], in); err != nil {
				return err
			}
			k := instructionKey{in.PC, in.Opcode}
			c := covered[k]
			if c == nil {
				c = &coveredInstruction{Instruction: in, NextPCs: map[int]int{}}
				covered[k] = c
			}
			c.Count++
			c.NextPCs[chunk.Steps[i].NextPC]++
		}
		total.Steps += r.Steps
		total.Reads += r.Reads
		total.DispatchRemaps += r.DispatchRemaps
		total.NoncontiguousReads += r.NoncontiguousReads
		total.PartialHandlers += r.PartialHandlers
		total.Issues = append(total.Issues, r.Issues...)
		manifest = append(manifest, map[string]any{"file": filepath.Base(path), "sha256": digest(b), "steps": r.Steps, "reads": r.Reads, "issues": len(r.Issues)})
		started, completed = chunk.Total, chunk.Completed
		truncated = truncated || chunk.Truncated
	}
	missing := [][2]int{}
	for i := 0; i < len(seen); i++ {
		if seen[i] {
			continue
		}
		start := i
		for i+1 < len(seen) && !seen[i+1] {
			i++
		}
		missing = append(missing, [2]int{start, i})
	}
	type frequency struct {
		PC    int `json:"pc"`
		Count int `json:"count"`
	}
	hot := []frequency{}
	for pc, count := range counts {
		hot = append(hot, frequency{pc, count})
	}
	sort.Slice(hot, func(i, j int) bool {
		if hot[i].Count == hot[j].Count {
			return hot[i].PC < hot[j].PC
		}
		return hot[i].Count > hot[j].Count
	})
	if len(hot) > 30 {
		hot = hot[:30]
	}
	ordered := make([]*coveredInstruction, 0, len(covered))
	for _, in := range covered {
		ordered = append(ordered, in)
	}
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i].Instruction, ordered[j].Instruction
		if a.PC == b.PC {
			return a.Opcode < b.Opcode
		}
		return a.PC < b.PC
	})
	if err = writeJSON(filepath.Join(out, "covered-instructions.json"), ordered); err != nil {
		return err
	}
	handlerDir := filepath.Join(out, "handlers")
	if err = os.MkdirAll(handlerDir, 0700); err != nil {
		return err
	}
	for i, handler := range ex.Handlers {
		if err = os.WriteFile(filepath.Join(handlerDir, fmt.Sprintf("handler-%03d.js", i)), []byte(handler+"\n"), 0600); err != nil {
			return err
		}
	}
	if err = writeJSON(filepath.Join(out, "observed-properties.json"), values.PropertyEvents); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "observed-calls.json"), values.Calls); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "native-calls.json"), values.NativeCalls); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "binary-captures.json"), values.BinaryCaptures); err != nil {
		return err
	}
	if err = values.nativeAudit(filepath.Join(filepath.Dir(directory), "tl-request-body.bin"), out); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "observed-frames.json"), values.Frames); err != nil {
		return err
	}
	if err = values.provenance(filepath.Join(filepath.Dir(directory), "tl-request-body.bin"), out); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "runtime-primitive-verification.json"), map[string]any{"compared": values.Compared, "nonprimitive_skipped": values.Nonprimitive, "missing_or_partial_skipped": values.Missing, "issues": values.Issues, "retained_strings": len(values.Pool), "property_events": len(values.PropertyEvents)}); err != nil {
		return err
	}
	if len(values.Issues) > 0 {
		return fmt.Errorf("%d runtime primitive mismatches", len(values.Issues))
	}
	return writeJSON(filepath.Join(out, "chunk-verification.json"), map[string]any{
		"source_sha256": digest(source), "profile_sha256": digest(b), "chunks": manifest,
		"completed_steps": total.Steps, "started_steps_at_last_chunk": started,
		"unrecorded_or_inflight_steps": started - completed, "missing_sequence_ranges_inclusive": missing,
		"reads": total.Reads, "dispatch_remaps": total.DispatchRemaps, "partial_handlers": total.PartialHandlers,
		"noncontiguous_reads": total.NoncontiguousReads, "issues": total.Issues, "observed_handlers": len(identities),
		"unique_pcs": len(counts), "most_executed_pcs": hot, "truncated_reported": truncated,
		"limitation": "Only completed records in retained chunks are verified. This does not prove application completion or cover unobserved instructions.",
	})
}
