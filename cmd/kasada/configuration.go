package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveFrameMetadata struct {
	ID             int
	EntryPC        int `json:"entry_pc"`
	ScopeID        int `json:"scope_id"`
	Callee, Parent *vm.LiveObservedValue
	Registers      []struct {
		Register int
		Value    *vm.LiveObservedValue
	} `json:"initial_registers"`
}

// This query consumes the same independently decoded original-step observations
// as the rest of verify-chunks. It follows opaque object identity, not string IDs
// as object pointers. String metadata reveals equality, not causal provenance.
func (a *liveValueAudit) configurationProvenance(out string, aliases map[int]map[string]bool) error {
	frames := map[int]liveFrameMetadata{}
	frameIDs := []int{}
	selected := []liveFrameMetadata{}
	for _, raw := range a.Frames {
		var frame liveFrameMetadata
		if err := json.Unmarshal(raw, &frame); err != nil {
			return err
		}
		if _, ok := frames[frame.ID]; ok {
			return fmt.Errorf("repeated runtime frame identity")
		}
		frames[frame.ID] = frame
		frameIDs = append(frameIDs, frame.ID)
		if frame.EntryPC == 172735 {
			selected = append(selected, frame)
		}
	}
	sort.Ints(frameIDs)
	frameShape := func(id int) map[string]any {
		frame, ok := frames[id]
		result := map[string]any{"frame_id": id, "frame_metadata_observed": ok}
		if ok {
			result["entry_pc"] = frame.EntryPC
			result["scope_id"] = frame.ScopeID
			if isObservedObject(frame.Callee) {
				result["callee_object_id"] = frame.Callee.ID
			}
			if isObservedObject(frame.Parent) {
				result["parent_frame_id"] = frame.Parent.ID
			}
		}
		return result
	}
	shape := func(value *vm.LiveObservedValue) (map[string]any, error) {
		if value == nil {
			return nil, nil
		}
		result := map[string]any{"type": value.Type}
		switch value.Type {
		case "object", "function":
			result["object_id"] = value.ID
			paths := []string{}
			for path := range aliases[value.ID] {
				paths = append(paths, path)
			}
			sort.Strings(paths)
			if len(paths) > 0 {
				result["candidate_aliases"] = paths
			}
		case "string":
			if value.ID < 0 || value.ID >= len(a.Pool) {
				return nil, fmt.Errorf("configuration field references missing string")
			}
			units := a.Pool[value.ID]
			encoded, _ := json.Marshal(units)
			result["string_id"] = value.ID
			result["utf16_units"] = len(units)
			result["units_json_sha256"] = digest(encoded)
		case "number", "boolean":
			result["value_json_sha256"] = digest(value.Value)
			if value.Special != "" {
				result["special"] = value.Special
			}
		}
		return result, nil
	}
	producers := func(value *vm.LiveObservedValue) ([]map[string]any, error) {
		result := []map[string]any{}
		if !isObservedObject(value) {
			return result, nil
		}
		if definition, ok := a.Definitions[value.ID]; ok {
			inputs := []map[string]any{}
			for _, read := range definition.Inputs {
				v, err := shape(read.Observed)
				if err != nil {
					return nil, err
				}
				inputs = append(inputs, map[string]any{"kind": read.Kind, "operand_pc": read.PC, "value": v})
			}
			result = append(result, map[string]any{"kind": "first-observed-destination", "sequence": definition.Sequence, "pc": definition.PC, "handler": definition.Handler, "frame": frameShape(definition.FrameID), "inputs": inputs})
		}
		for _, call := range a.Calls {
			v := wireObject(call["result"])
			if !isObservedObject(v) || v.ID != value.ID {
				continue
			}
			target, err := shape(wireObject(call["target"]))
			if err != nil {
				return nil, err
			}
			result = append(result, map[string]any{"kind": "observed-call-result-alias", "call_id": call["id"], "sequence": call["sequence"], "pc": call["pc"], "frame_id": call["frame_id"], "target": target})
		}
		if value.Type == "function" {
			for _, id := range frameIDs {
				frame := frames[id]
				if isObservedObject(frame.Callee) && frame.Callee.ID == value.ID {
					result = append(result, map[string]any{"kind": "observed-callee-entry", "frame": frameShape(frame.ID)})
				}
			}
		}
		return result, nil
	}
	results := []map[string]any{}
	for _, frame := range selected {
		var object *vm.LiveObservedValue
		for _, reg := range frame.Registers {
			if reg.Register == 4 {
				object = reg.Value
				break
			}
		}
		if !isObservedObject(object) {
			return fmt.Errorf("transport configuration input is not an observed object")
		}
		fields := map[string][]map[string]any{}
		fieldObjects := map[int]*vm.LiveObservedValue{}
		for _, event := range a.PropertyEvents {
			owner := wireObject(event["owner"])
			if !isObservedObject(owner) || owner.ID != object.ID {
				continue
			}
			key, ok := event["key"].(string)
			if !ok {
				continue
			}
			v := wireObject(event["result"])
			summary, err := shape(v)
			if err != nil {
				return err
			}
			frameID, _ := event["frame_id"].(int)
			fields[key] = append(fields[key], map[string]any{"sequence": event["sequence"], "pc": event["pc"], "handler": event["handler"], "operation": event["operation"], "frame": frameShape(frameID), "value": summary})
			if isObservedObject(v) {
				fieldObjects[v.ID] = v
			}
		}
		for _, events := range fields {
			sort.SliceStable(events, func(i, j int) bool { return events[i]["sequence"].(int) < events[j]["sequence"].(int) })
		}
		inputShape, err := shape(object)
		if err != nil {
			return err
		}
		inputProducers, err := producers(object)
		if err != nil {
			return err
		}
		objectProducers := map[int][]map[string]any{}
		for id, v := range fieldObjects {
			p, err := producers(v)
			if err != nil {
				return err
			}
			objectProducers[id] = p
		}
		results = append(results, map[string]any{"transport_frame": frameShape(frame.ID), "configuration_input": inputShape, "configuration_producers": inputProducers, "field_events": fields, "field_object_producers": objectProducers})
	}
	return writeJSON(filepath.Join(out, "configuration-provenance.json"), map[string]any{"transport_entry_pc": 172735, "invocations": results, "limitations": []string{"Only observed completed instructions and recognized property effects are included.", "Sequence numbers order instruction starts; getters, setters, reentrancy and fused instructions can interleave effects.", "First observed destination and call-result aliases do not necessarily establish object creation.", "String IDs and hashes show value equality, not object identity or unique causal origin.", "Candidate browser aliases may be mutable and are capped by the shared alias analysis.", "Values are represented by types, opaque IDs, lengths and hashes; raw configuration and fingerprint values are omitted."}})
}
