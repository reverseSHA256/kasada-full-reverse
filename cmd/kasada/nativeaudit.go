package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"unicode/utf8"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type derivedHandler struct{ Original, Derived string }
type nativeArgument struct {
	Key   *string
	Value *vm.LiveObservedValue
}
type observedNativeCall struct {
	ID                               int
	Parent                           *int
	Sequence, PC                     int
	FrameID                          int `json:"frame_id"`
	Mode                             string
	Target, Receiver, Result, Thrown *vm.LiveObservedValue
	EffectiveTarget                  *vm.LiveObservedValue `json:"effective_target"`
	EffectiveReceiver                *vm.LiveObservedValue `json:"effective_receiver"`
	ArgumentReads                    []nativeArgument      `json:"argument_reads"`
	EffectiveArguments               []nativeArgument      `json:"effective_argument_reads"`
}

func validateDerivedHandler(ex *vm.LiveExtraction, pair derivedHandler) error {
	found := false
	for _, h := range ex.Handlers {
		if h == pair.Original {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("derived handler has no exact original source identity")
	}
	apply := regexp.MustCompile(`n\.R\[2\]=([a-zA-Z_$]+)\.apply\(([a-zA-Z_$]+),([a-zA-Z_$]+)\)`)
	direct := regexp.MustCompile(`a\(n,v\((i,o,r|i,o|i|)\)\)`)
	want := apply.ReplaceAllString(pair.Original, `n.R[2]=__liveApply($1,$2,$3)`)
	want = direct.ReplaceAllString(want, `a(n,__liveDirect(v,[$1]))`)
	construct := regexp.MustCompile(`new\(Function\.bind\.apply\(v,i\)\)`)
	want = construct.ReplaceAllString(want, `__liveConstruct(__liveApply(Function.bind,v,i))`)
	if want != pair.Derived {
		return fmt.Errorf("derived handler contains an unaccounted rewrite")
	}
	return nil
}

func (a *liveValueAudit) nativeAudit(bodyPath, out string) error {
	seen := map[int]bool{}
	calls := []observedNativeCall{}
	for _, raw := range a.NativeCalls {
		var c observedNativeCall
		if err := json.Unmarshal(raw, &c); err != nil {
			return err
		}
		if c.ID <= 0 || seen[c.ID] {
			return fmt.Errorf("invalid/duplicate native call ID %d", c.ID)
		}
		seen[c.ID] = true
		calls = append(calls, c)
	}
	sort.Slice(calls, func(i, j int) bool { return calls[i].ID < calls[j].ID })
	missing := []int{}
	for i := 1; i <= a.NativeCallCount; i++ {
		if !seen[i] {
			missing = append(missing, i)
		}
	}
	for _, c := range calls {
		if c.Parent != nil && (*c.Parent >= c.ID || !seen[*c.Parent]) {
			return fmt.Errorf("native call %d has an unresolved parent", c.ID)
		}
	}
	// Prefer actual boundary targets over generic Function.prototype.apply
	// aliases. Keep constructor observations, which the boundary hook does not
	// replace. No transitive property-name alias proves immutable ownership.
	if len(calls) > 0 {
		constructors := []map[string]any{}
		for _, c := range a.Calls {
			if c["kind"] == "construct" {
				constructors = append(constructors, c)
			}
		}
		a.Calls = constructors
		for _, c := range calls {
			target, receiver := c.Target, c.Receiver
			if c.EffectiveTarget != nil {
				target, receiver = c.EffectiveTarget, c.EffectiveReceiver
			} else if a.NativeApply != nil && target != nil && target.ID == a.NativeApply.ID {
				continue
			}
			kind := "observed-native"
			if c.Mode == "construct" {
				kind = "construct"
			}
			a.Calls = append(a.Calls, map[string]any{"id": c.ID, "sequence": c.Sequence, "pc": c.PC, "frame_id": c.FrameID, "kind": kind, "target": target, "receiver": receiver, "result": c.Result, "thrown": c.Thrown})
		}
	}
	jsonCandidates := map[int]map[string]any{}
	checkedStrings := map[int]bool{}
	for _, call := range calls {
		r := call.Result
		if r == nil || r.Type != "string" || r.ID < 0 || r.ID >= len(a.Pool) {
			continue
		}
		if !checkedStrings[r.ID] {
			checkedStrings[r.ID] = true
			units := a.Pool[r.ID]
			if len(units) >= 128 {
				b := []byte(vm.UTF16String(units))
				if len(b) > 0 && (b[0] == '{' || b[0] == '[') && json.Valid(b) {
					var value any
					if err := json.Unmarshal(b, &value); err != nil {
						return err
					}
					shape := map[string]any{"string_id": r.ID, "utf16_units": len(units), "utf8_bytes": len(b), "sha256": digest(b), "call_sites": []map[string]any{}}
					switch v := value.(type) {
					case map[string]any:
						keys := []string{}
						for k := range v {
							keys = append(keys, k)
						}
						sort.Strings(keys)
						shape["root_kind"] = "object"
						shape["keys"] = keys
					case []any:
						shape["root_kind"] = "array"
						shape["length"] = len(v)
					}
					jsonCandidates[r.ID] = shape
				}
			}
		}
		if candidate := jsonCandidates[r.ID]; candidate != nil {
			candidate["call_sites"] = append(candidate["call_sites"].([]map[string]any), map[string]any{"call_id": call.ID, "pc": call.PC, "frame_id": call.FrameID, "target": call.Target, "effective_target": call.EffectiveTarget})
		}
	}
	candidates := []map[string]any{}
	for _, c := range jsonCandidates {
		candidates = append(candidates, c)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i]["utf16_units"].(int) > candidates[j]["utf16_units"].(int) })
	if err := writeJSON(filepath.Join(out, "runtime-json-candidates.json"), candidates); err != nil {
		return err
	}
	frameInputs := []map[string]any{}
	entries := map[int]int{}
	for _, raw := range a.Frames {
		var frame struct {
			ID               int
			EntryPC          int `json:"entry_pc"`
			Callee, Parent   *vm.LiveObservedValue
			InitialRegisters []struct {
				Register int
				Value    *vm.LiveObservedValue
			} `json:"initial_registers"`
		}
		if err := json.Unmarshal(raw, &frame); err != nil {
			return err
		}
		entries[frame.EntryPC]++
		for _, r := range frame.InitialRegisters {
			v := r.Value
			if v == nil || v.Type != "string" {
				continue
			}
			if v.ID < 0 || v.ID >= len(a.Pool) {
				return fmt.Errorf("frame input references missing string")
			}
			units := a.Pool[v.ID]
			if len(units) < 128 {
				continue
			}
			b := []byte(vm.UTF16String(units))
			shape := "text"
			if json.Valid(b) {
				shape = "json"
			}
			frameInputs = append(frameInputs, map[string]any{"frame_id": frame.ID, "entry_pc": frame.EntryPC, "callee": frame.Callee, "parent": frame.Parent, "register": r.Register, "string_id": v.ID, "utf16_units": len(units), "sha256": digest(b), "shape": shape, "matches_observed_json_result": jsonCandidates[v.ID] != nil})
		}
	}
	if err := writeJSON(filepath.Join(out, "frame-input-provenance.json"), map[string]any{"frames": len(a.Frames), "unique_entries": len(entries), "entry_counts": entries, "large_string_inputs": frameInputs, "limitation": "Initial own data registers are observed; they are not a complete closure/scope alias graph or all possible invocation paths."}); err != nil {
		return err
	}
	body, err := os.ReadFile(bodyPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(body) > 0 {
		histogram := [256]int{}
		printable := 0
		for _, b := range body {
			histogram[b]++
			if b >= 32 && b < 127 {
				printable++
			}
		}
		entropy := 0.0
		for _, n := range histogram {
			if n > 0 {
				p := float64(n) / float64(len(body))
				entropy -= p * math.Log2(p)
			}
		}
		if err = writeJSON(filepath.Join(out, "payload-statistics.json"), map[string]any{"bytes": len(body), "sha256": digest(body), "valid_utf8": utf8.Valid(body), "valid_json": json.Valid(body), "ascii_printable_fraction": float64(printable) / float64(len(body)), "byte_entropy_bits": entropy, "limitation": "Distribution and syntax are observations, not proof of an encoding or encryption algorithm."}); err != nil {
			return err
		}
	}
	matches := []map[string]any{}
	lineage := []map[string]any{}
	captures := 0
	truncated := 0
	for _, raw := range a.BinaryCaptures {
		var c struct {
			CallID    int `json:"call_id"`
			Key       string
			Object    *vm.LiveObservedValue
			Bytes     []byte
			Length    int `json:"bytes_length"`
			Truncated bool
		}
		if err = json.Unmarshal(raw, &c); err != nil {
			return err
		}
		captures++
		if c.Truncated {
			truncated++
			continue
		}
		if len(c.Bytes) != c.Length {
			return fmt.Errorf("binary capture length mismatch")
		}
		if len(body) > 0 && bytes.Equal(body, c.Bytes) {
			match := map[string]any{"call_id": c.CallID, "key": c.Key, "object": c.Object, "bytes": len(c.Bytes), "sha256": digest(c.Bytes)}
			for _, call := range calls {
				if call.ID == c.CallID {
					match["pc"] = call.PC
					match["frame_id"] = call.FrameID
					match["target"] = call.Target
					match["effective_target"] = call.EffectiveTarget
				}
			}
			constructors := []map[string]any{}
			if c.Object != nil {
				for _, call := range calls {
					if call.Mode != "construct" || call.Result == nil || call.Result.ID != c.Object.ID {
						continue
					}
					ctor := map[string]any{"call_id": call.ID, "pc": call.PC, "sequence": call.Sequence, "target": call.EffectiveTarget, "arguments": call.EffectiveArguments}
					if call.EffectiveTarget != nil {
						d := a.Definitions[call.EffectiveTarget.ID]
						if d.Handler == 156 && len(d.DecodedInputs) > 0 && d.DecodedInputs[0].Operand.Kind == "string" {
							ctor["source_global_name"] = d.DecodedInputs[0].Operand.Value
						}
					}
					constructors = append(constructors, ctor)
				}
			}
			match["constructors"] = constructors
			matches = append(matches, match)
			if c.Object != nil {
				type use struct{ id, before int }
				before := int(^uint(0) >> 1)
				for _, call := range calls {
					if call.ID == c.CallID {
						before = call.Sequence
						break
					}
				}
				queue := []use{{c.Object.ID, before}}
				visited := map[int]bool{}
				for len(queue) > 0 && len(visited) < 32 {
					current := queue[0]
					queue = queue[1:]
					id := current.id
					if visited[id] {
						continue
					}
					visited[id] = true
					d, ok := a.Definitions[id]
					if !ok {
						continue
					}
					writes := []map[string]any{}
					for _, e := range a.PropertyEvents {
						owner := wireObject(e["owner"])
						seq, _ := e["sequence"].(int)
						if e["operation"] == "set" && isObservedObject(owner) && owner.ID == id && seq <= current.before {
							writes = append(writes, e)
							if value := wireObject(e["result"]); isObservedObject(value) {
								queue = append(queue, use{value.ID, seq})
							}
						}
					}
					lineage = append(lineage, map[string]any{"object_id": id, "used_at_sequence": current.before, "first_observed_destination": d, "candidate_prior_writes": writes})
					for _, r := range d.Inputs {
						if isObservedObject(r.Observed) {
							queue = append(queue, use{r.Observed.ID, d.Sequence})
						}
					}
				}
			}
		}
	}
	if err = writeJSON(filepath.Join(out, "payload-object-lineage.json"), map[string]any{"objects": lineage, "limitation": "First observed destination is not necessarily creation. Prior writes are candidates ordered by instruction start; getters, setters and reentrancy remain explicit limitations."}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "native-call-verification.json"), map[string]any{"completed_calls": len(calls), "started_calls": a.NativeCallCount, "missing_or_inflight_call_ids": missing, "binary_captures": captures, "truncated_binary_captures": truncated, "exact_tl_body_matches": matches, "authority": "derived handler call-boundary experiment, original-to-derived rewrites independently checked; paired controlled effects tests retained separately"})
}
