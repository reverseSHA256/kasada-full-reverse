package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// Observe VM-owned data descriptors only. Never call a function, getter or
// coercion to infer closure/caller identity. Object IDs are independent of the
// existing trace's frame numbering, so observation cannot renumber its steps.
const liveBootstrapCallerInstrumentation = `var graphIDs=new WeakMap(),graphNext=0,frameRecords=[],closureRecords=[],closureSeen=new WeakSet();
function graphID(value){if(value===null||(typeof value!=="object"&&typeof value!=="function"))return null;if(!graphIDs.has(value))graphIDs.set(value,++graphNext);return graphIDs.get(value)}
function graphWire(value){var result=wire(value),id=graphID(value);if(id!==null)result.object_id=id;return result}
function ownData(object,key){if(object===null||(typeof object!=="object"&&typeof object!=="function"))return {present:false};var d=Object.getOwnPropertyDescriptor(object,key);if(!d)return {present:false};if(!("value"in d))return {present:true,accessor:true};return {present:true,value:d.value}}
function graphFields(object,names){var result={};for(var name of names){var d=ownData(object,name);result[name]=d.present&&!d.accessor?{present:true,value:graphWire(d.value)}:d}return result}
function closureMetadata(value){var d=ownData(value,L);if(!d.present||d.accessor)return null;var self=ownData(d.value,"u");if(!self.present||self.accessor||self.value!==value)return null;return graphFields(d.value,["u","X","O","I"])}
function captureClosure(value){if(typeof value!=="function"||closureSeen.has(value))return;var metadata=closureMetadata(value);if(metadata===null)return;closureSeen.add(value);var step=stack.length?stack[stack.length-1]:null;closureRecords.push({object_id:graphID(value),first_store_sequence:step?step.sequence:null,metadata:metadata})}
function frameID(frame){if(!frames.has(frame)){frames.set(frame,++nextFrame);var scope=ownData(frame,"1");frameRecords.push({frame_id:frames.get(frame),register_object_id:graphID(frame),observed_after_sequence:steps.length?steps[steps.length-1].sequence:null,entry_pc:graphWire(ownData(frame,"0").value),scope_id:scope.present&&!scope.accessor?graphID(scope.value):null,scope_fields:scope.present&&!scope.accessor?graphFields(scope.value,["_","T","R","v","O","I"]):scope})}return frames.get(frame)}
`

func liveBootstrapCallerProbes(input, reference, trace, out string) error {
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	ref, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	dir := filepath.Dir(trace)
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return err
	}
	var manifest struct {
		SourceSHA256    string `json:"source_sha256"`
		ReferenceSHA256 string `json:"reference_sha256"`
		TracedSHA256    string `json:"traced_script_sha256"`
	}
	if err = json.Unmarshal(b, &manifest); err != nil {
		return err
	}
	if manifest.SourceSHA256 != digest(source) || manifest.ReferenceSHA256 != digest(ref) {
		return fmt.Errorf("caller probe source/reference identity mismatch")
	}
	b, err = os.ReadFile(filepath.Join(dir, "original-bootstrap-traced.js"))
	if err != nil {
		return err
	}
	if digest(b) != manifest.TracedSHA256 {
		return fmt.Errorf("caller probe original harness identity mismatch")
	}
	script := string(b)
	replacements := [][2]string{
		{`function frameID(frame){if(!frames.has(frame))frames.set(frame,++nextFrame);return frames.get(frame)}`, liveBootstrapCallerInstrumentation},
		{`var result=store(e,value);threw=false;return result`, `var result=store(e,value);threw=false;captureClosure(value);return result`},
		{`return {host_events:hostEvents,name:data.name,error:error,`, `return {frame_records:frameRecords,closure_records:closureRecords,host_events:hostEvents,name:data.name,error:error,`},
		{`var baselineSteps=baseline.steps,tracedSteps=traced.steps;delete baseline.steps;delete traced.steps;`, `var baselineSteps=baseline.steps,tracedSteps=traced.steps,frameRecords=traced.frame_records,closureRecords=traced.closure_records;delete baseline.steps;delete traced.steps;delete baseline.frame_records;delete traced.frame_records;delete baseline.closure_records;delete traced.closure_records;`},
		{`results.push({name:data.name,baseline:baseline,`, `results.push({frame_records:frameRecords,closure_records:closureRecords,name:data.name,baseline:baseline,`},
	}
	for _, r := range replacements {
		if strings.Count(script, r[0]) != 1 {
			return fmt.Errorf("caller probe instrumentation boundary mismatch: %s", r[0])
		}
		script = strings.Replace(script, r[0], r[1], 1)
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	path := filepath.Join(out, "original-bootstrap-callers.js")
	if err = os.WriteFile(path, []byte(script), 0600); err != nil {
		return err
	}
	if err = preprocess(path, filepath.Join(out, "preprocess")); err != nil {
		return err
	}
	if err = astRun([]string{path}, filepath.Join(out, "babel")); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "node", path).Output()
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), data, 0600); err != nil {
		return err
	}
	goja, err := runGojaReference(script)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "goja.json"), goja, 0600); err != nil {
		return err
	}
	oracle, err := os.ReadFile(trace)
	if err != nil {
		return err
	}
	var original, observed struct{ Results []map[string]any }
	if err = json.Unmarshal(oracle, &original); err != nil {
		return err
	}
	if err = json.Unmarshal(data, &observed); err != nil {
		return err
	}
	if len(original.Results) != 1 || len(observed.Results) != 1 {
		return fmt.Errorf("caller probe result count mismatch")
	}
	for _, field := range []string{"name", "baseline", "traced", "steps", "equivalent"} {
		if !reflect.DeepEqual(original.Results[0][field], observed.Results[0][field]) {
			return fmt.Errorf("caller instrumentation changed original field %s", field)
		}
	}
	steps := observed.Results[0]["steps"].([]any)
	records := observed.Results[0]["closure_records"].([]any)
	factories := 0
	for _, raw := range records {
		record := raw.(map[string]any)
		sequence := int(record["first_store_sequence"].(float64))
		if sequence < 0 || sequence >= len(steps) {
			return fmt.Errorf("closure provenance sequence outside trace")
		}
		step := steps[sequence].(map[string]any)
		_, factory := vm.CompileLiveClosure(step["source"].(string))
		record["source_is_closure_factory"] = factory
		if factory {
			factories++
		}
	}
	if err = writeJSON(filepath.Join(out, "closure-provenance.json"), map[string]any{"frames": observed.Results[0]["frame_records"], "closures": records, "first_observed_stores": len(records), "source_bound_factory_stores": factories, "limitation": "First observed stored closure is not assumed to be creation unless its exact original source compiles as a known closure factory. IDs are per-run object identities. Only this bootstrap path is covered; opaque values are not full heap equivalence or application/header completion."}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{"source_sha256": digest(source), "reference_sha256": digest(ref), "input_harness_sha256": manifest.TracedSHA256, "script_sha256": digest([]byte(script)), "original_trace_sha256": digest(oracle), "node_sha256": digest(data), "goja_sha256": digest(goja), "all_original_node_fields_unchanged": true, "command": []string{"node", path}, "limitation": "Original VM source/handlers/readers/dispatch remain unchanged. New observation reads own data descriptors on VM-owned frames, scopes and functions. Deliberately failing DOM dependency host; no real browser or protected request."})
}

// Retain the exact original call/closure wrapper sources separately from the
// large opaque program-word literal, so static tools can inspect the actual
// lexical bindings rather than a rewritten high-level pseudocode substitute.
func liveCallerSources(input, reference, out, at string) error {
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	ref, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	var original struct {
		HandlerKey uint16 `json:"handler_key"`
		Handlers   []struct {
			Opcode int
			Source string
		}
	}
	if err = json.Unmarshal(ref, &original); err != nil {
		return err
	}
	when, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return err
	}
	extraction, err := vm.ExtractLiveScript(string(source), when, original.HandlerKey)
	if err != nil {
		return err
	}
	helpers, hashes, err := originalLiveKernelHelpers(string(source), false)
	if err != nil {
		return err
	}
	var js strings.Builder
	js.WriteString(helpers)
	js.WriteString("\nvar handlers={};\n")
	count := 0
	for _, h := range original.Handlers {
		if h.Opcode < 0 || h.Opcode >= len(extraction.Handlers) || extraction.Handlers[h.Opcode] != h.Source {
			return fmt.Errorf("original caller source mismatch at %d", h.Opcode)
		}
		_, closure := vm.CompileLiveClosure(h.Source)
		calls, call := vm.CompileLiveCalls(h.Source)
		if !closure && (!call || calls.SHA256 == "") {
			continue
		}
		fmt.Fprintf(&js, "handlers[%d]=(%s);\n", h.Opcode, h.Source)
		hashes[fmt.Sprintf("handler:%d", h.Opcode)] = digest([]byte(h.Source))
		count++
	}
	path := filepath.Join(out, "source", "original-callers.js")
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if err = os.WriteFile(path, []byte(js.String()), 0600); err != nil {
		return err
	}
	if err = preprocess(path, filepath.Join(out, "preprocess")); err != nil {
		return err
	}
	if err = astRun([]string{path, filepath.Join(out, "preprocess", "webcrack-2.16.0", "deobfuscated.js")}, filepath.Join(out, "babel")); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{"source_sha256": digest(source), "reference_sha256": digest(ref), "module_sha256": digest([]byte(js.String())), "original_body_sha256": hashes, "handlers": count, "all_189_handler_sources_revalidated": true, "extraction_at": at, "authority": "Exact original helper bodies and recovered handler sources; no source is executed by this export.", "limitation": "The original lexical program/table/dispatch bindings remain unresolved external dependencies in this inert module. Static wrapper relations do not establish VM-bytecode application data flow or actual caller coverage."})
}

type bootstrapGraphValue struct {
	Kind, Bits string
	ObjectID   int `json:"object_id"`
}
type bootstrapGraphField struct {
	Present, Accessor bool
	Value             bootstrapGraphValue
}
type bootstrapGraphFrame struct {
	FrameID               int                            `json:"frame_id"`
	RegisterObjectID      int                            `json:"register_object_id"`
	ObservedAfterSequence *int                           `json:"observed_after_sequence"`
	EntryPC               bootstrapGraphValue            `json:"entry_pc"`
	ScopeID               int                            `json:"scope_id"`
	ScopeFields           map[string]bootstrapGraphField `json:"scope_fields"`
}

func bootstrapGraphNumber(v bootstrapGraphValue) (int, error) {
	if v.Kind != "number" {
		return 0, fmt.Errorf("caller graph expected numeric PC")
	}
	bits, err := strconv.ParseUint(v.Bits, 16, 64)
	if err != nil {
		return 0, err
	}
	n := math.Float64frombits(bits)
	if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 270793 || math.Trunc(n) != n {
		return 0, fmt.Errorf("caller graph PC outside original program")
	}
	return int(n), nil
}

func verifyLiveBootstrapCallers(trace, out string) error {
	manifestBytes, err := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil {
		return err
	}
	var manifest struct {
		TraceSHA  string `json:"original_trace_sha256"`
		ScriptSHA string `json:"script_sha256"`
		NodeSHA   string `json:"node_sha256"`
		GojaSHA   string `json:"goja_sha256"`
	}
	if err = json.Unmarshal(manifestBytes, &manifest); err != nil {
		return err
	}
	traceBytes, err := os.ReadFile(trace)
	if err != nil {
		return err
	}
	scriptBytes, err := os.ReadFile(filepath.Join(out, "original-bootstrap-callers.js"))
	if err != nil {
		return err
	}
	if digest(traceBytes) != manifest.TraceSHA || digest(scriptBytes) != manifest.ScriptSHA {
		return fmt.Errorf("caller graph original trace/script identity mismatch")
	}
	differences := []map[string]any{}
	profiles := map[string]map[string]any{}
	hashes := map[string]string{}
	for _, runtime := range []string{"node", "goja", "frida"} {
		b, err := os.ReadFile(filepath.Join(out, runtime+".json"))
		if err != nil {
			return err
		}
		hashes[runtime] = digest(b)
		if runtime == "node" && hashes[runtime] != manifest.NodeSHA || runtime == "goja" && hashes[runtime] != manifest.GojaSHA {
			return fmt.Errorf("caller graph original %s report identity mismatch", runtime)
		}
		var report struct{ Results []map[string]any }
		if err = json.Unmarshal(b, &report); err != nil {
			return err
		}
		if len(report.Results) != 1 {
			return fmt.Errorf("caller report result count mismatch")
		}
		profiles[runtime] = report.Results[0]
		b, err = os.ReadFile(filepath.Join(filepath.Dir(trace), runtime+"-traced.json"))
		if err != nil {
			return err
		}
		var original struct{ Results []map[string]any }
		if err = json.Unmarshal(b, &original); err != nil {
			return err
		}
		if len(original.Results) != 1 {
			return fmt.Errorf("original caller report count mismatch")
		}
		for _, field := range []string{"name", "baseline", "traced", "steps", "equivalent"} {
			if !reflect.DeepEqual(original.Results[0][field], report.Results[0][field]) {
				differences = append(differences, map[string]any{"runtime": runtime, "kind": "instrumentation-changed-original-field", "field": field})
			}
		}
	}
	for _, runtime := range []string{"goja", "frida"} {
		for _, field := range []string{"frame_records", "closure_records"} {
			if !reflect.DeepEqual(profiles["node"][field], profiles[runtime][field]) {
				differences = append(differences, map[string]any{"runtime": runtime, "kind": "graph-profile-differs", "field": field})
			}
		}
	}
	if err := writeJSON(filepath.Join(out, "runtime-verification.json"), map[string]any{"runtime_sha256": hashes, "differences": differences, "all_instrumented_original_fields_unchanged": len(differences) == 0, "all_graph_fields_match": len(differences) == 0, "limitation": "Only frame/closure identity observations are compared across engines here. The original QJS one-bit operand trace disagreement remains separately recorded; no full runtime equality is asserted."}); err != nil {
		return err
	}
	if len(differences) != 0 {
		return fmt.Errorf("caller graph verification differs; exact fields retained")
	}
	b, _ := json.Marshal(profiles["node"])
	var graph struct {
		Frames   []bootstrapGraphFrame `json:"frame_records"`
		Closures []struct {
			ObjectID           int `json:"object_id"`
			FirstStoreSequence int `json:"first_store_sequence"`
			Metadata           map[string]bootstrapGraphField
		} `json:"closure_records"`
		Steps []struct {
			Sequence   int
			PC         bootstrapGraphValue
			Source     string
			Frame      int
			FrameAfter int `json:"frame_after"`
		}
	}
	if err := json.Unmarshal(b, &graph); err != nil {
		return err
	}
	frameByRegisters := map[int]int{}
	frameByScope := map[int]int{}
	frameByID := map[int]bootstrapGraphFrame{}
	for _, frame := range graph.Frames {
		frameByRegisters[frame.RegisterObjectID] = frame.FrameID
		frameByScope[frame.ScopeID] = frame.FrameID
		frameByID[frame.FrameID] = frame
	}
	invocations := []map[string]any{}
	for _, frame := range graph.Frames {
		callee := frame.ScopeFields["T"].Value.ObjectID
		if callee == 0 {
			continue
		}
		entry, err := bootstrapGraphNumber(frame.EntryPC)
		if err != nil {
			return err
		}
		item := map[string]any{"frame_id": frame.FrameID, "entry_pc": entry, "callee_object_id": callee, "parent_scope_frame_id": frameByScope[frame.ScopeFields["O"].Value.ObjectID]}
		found := false
		for _, closure := range graph.Closures {
			if closure.ObjectID != callee {
				continue
			}
			found = true
			sequence := closure.FirstStoreSequence
			if sequence < 0 || sequence >= len(graph.Steps) {
				return fmt.Errorf("closure graph invalid store sequence")
			}
			store := graph.Steps[sequence]
			pc, err := bootstrapGraphNumber(store.PC)
			if err != nil {
				return err
			}
			metaEntry, err := bootstrapGraphNumber(closure.Metadata["X"].Value)
			if err != nil {
				return err
			}
			if metaEntry != entry {
				return fmt.Errorf("closure metadata entry differs from invoked entry")
			}
			if closure.Metadata["u"].Value.ObjectID != callee || closure.Metadata["O"].Value.ObjectID != frame.ScopeFields["O"].Value.ObjectID {
				return fmt.Errorf("closure self/captured scope identity differs from invocation")
			}
			_, factory := vm.CompileLiveClosure(store.Source)
			item["first_store_sequence"], item["first_store_pc"], item["source_is_closure_factory"] = sequence, pc, factory
			item["captured_scope_frame_id"] = frameByScope[closure.Metadata["O"].Value.ObjectID]
			break
		}
		if !found {
			return fmt.Errorf("invoked bootstrap closure has no observed origin")
		}
		if frame.ObservedAfterSequence == nil {
			return fmt.Errorf("invoked closure lacks callsite observation")
		}
		sequence := *frame.ObservedAfterSequence
		if sequence < 0 || sequence >= len(graph.Steps) {
			return fmt.Errorf("callsite outside trace")
		}
		call := graph.Steps[sequence]
		pc, err := bootstrapGraphNumber(call.PC)
		if err != nil {
			return err
		}
		if call.FrameAfter != frame.FrameID {
			return fmt.Errorf("callsite does not switch to observed closure frame")
		}
		if call.Frame != frameByRegisters[frame.ScopeFields["R"].Value.ObjectID] {
			return fmt.Errorf("closure callsite differs from observed caller frame")
		}
		item["call_sequence"], item["call_pc"], item["caller_frame_id"] = sequence, pc, frameByRegisters[frame.ScopeFields["R"].Value.ObjectID]
		chain := []int{frame.FrameID}
		seen := map[int]bool{frame.FrameID: true}
		current := frame
		for {
			parent := frameByRegisters[current.ScopeFields["R"].Value.ObjectID]
			if parent == 0 {
				break
			}
			if seen[parent] {
				return fmt.Errorf("caller graph contains a cycle")
			}
			seen[parent] = true
			chain = append(chain, parent)
			current = frameByID[parent]
		}
		item["observed_caller_chain"] = chain
		invocations = append(invocations, item)
	}
	last := graph.Steps[len(graph.Steps)-1]
	lastPC, err := bootstrapGraphNumber(last.PC)
	if err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "caller-chain.json"), map[string]any{"frames": len(graph.Frames), "source_bound_closures_observed": len(graph.Closures), "invocations": invocations, "dom_boundary_frame_id": last.Frame, "dom_boundary_call_sequence": last.Sequence, "dom_boundary_call_pc": lastPC, "limitation": "Only observed bootstrap invocations are covered. Factory source and concrete metadata/captured-scope identity establish these links; the remaining static closures, indirect calls, browser execution and headers remain open."})
}

// Match concrete Go identities with original per-run IDs via the already exact
// instruction trace. No original object or captured metadata is injected into
// Go execution. Metadata is read only from the VM-owned plain record type;
// arbitrary accessor/exotic hosts are rejected by this evidence inspector.
func verifyGoBootstrapCallers(steps []*vm.LiveKernelStep, frames map[*vm.LiveControlFrame]int, frameJSON, closureJSON json.RawMessage) (map[string]any, error) {
	var expectedFrames []bootstrapGraphFrame
	var closures []struct {
		ObjectID           int `json:"object_id"`
		FirstStoreSequence int `json:"first_store_sequence"`
		Metadata           map[string]struct {
			Present, Accessor bool
			Value             map[string]any
		}
	}
	if err := json.Unmarshal(frameJSON, &expectedFrames); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(closureJSON, &closures); err != nil {
		return nil, err
	}
	byFrame := map[int]*vm.LiveControlFrame{}
	byScope := map[int]*vm.LiveScope{}
	for frame, id := range frames {
		byFrame[id] = frame
	}
	for _, f := range expectedFrames {
		frame := byFrame[f.FrameID]
		if frame == nil || frame.Scope == nil {
			return nil, fmt.Errorf("Go caller graph missing frame %d", f.FrameID)
		}
		byScope[f.ScopeID] = frame.Scope
	}
	functions := map[int]vm.LiveValue{}
	captured := map[int]*vm.LiveScope{}
	for _, closure := range closures {
		seq := closure.FirstStoreSequence
		if seq < 0 || seq >= len(steps) {
			return nil, fmt.Errorf("Go closure sequence outside run")
		}
		step := steps[seq]
		if _, ok := vm.CompileLiveClosure(step.Source); !ok {
			return nil, fmt.Errorf("Go first closure store is not an original factory")
		}
		var value vm.LiveValue
		for _, read := range step.Reads {
			if read.Kind == "destination" {
				value = read.Value
				break
			}
		}
		function, ok := value.Object.(*vm.LiveFunction)
		if !ok {
			return nil, fmt.Errorf("Go factory did not store a concrete function")
		}
		d, present, err := function.OwnProperty(vm.LivePrimitive(vm.String("metadata")))
		if err != nil {
			return nil, err
		}
		if !present || d.Accessor || d.Value.Object == nil || reflect.TypeOf(d.Value.Object).String() != "*vm.liveControlRecord" {
			return nil, fmt.Errorf("Go closure metadata is not the verified VM-owned data record")
		}
		get := func(key string) (vm.LiveValue, error) { return d.Value.Object.Get(vm.LivePrimitive(vm.String(key))) }
		self, err := get("u")
		if err != nil {
			return nil, err
		}
		if self.Object != function {
			return nil, fmt.Errorf("Go closure self identity mismatch")
		}
		for _, key := range []string{"X", "I"} {
			v, err := get(key)
			if err != nil {
				return nil, err
			}
			if v.Object != nil || v.Symbol != nil {
				return nil, fmt.Errorf("Go closure metadata %s is outside primitive observation profile", key)
			}
			wire := map[string]any{"kind": "undefined"}
			switch v.Primitive.Kind {
			case vm.KindNumber:
				wire = map[string]any{"kind": "number", "bits": fmt.Sprintf("%016x", math.Float64bits(v.Primitive.Num))}
			case vm.KindString:
				units := []any{}
				for _, u := range vm.UTF16Units(v.Primitive.Str) {
					units = append(units, float64(u))
				}
				wire = map[string]any{"kind": "string", "units": units}
			case vm.KindBoolean:
				wire = map[string]any{"kind": "boolean", "boolean": v.Primitive.Bool}
			case vm.KindNull:
				wire = map[string]any{"kind": "null"}
			}
			if !closure.Metadata[key].Present || closure.Metadata[key].Accessor || !reflect.DeepEqual(wire, closure.Metadata[key].Value) {
				return nil, fmt.Errorf("Go closure metadata %s differs at sequence %d", key, seq)
			}
		}
		parent, err := get("O")
		if err != nil {
			return nil, err
		}
		token, ok := parent.Object.(vm.LiveScopeCarrier)
		if !ok {
			return nil, fmt.Errorf("Go closure captured scope lacks identity token")
		}
		scopeID, ok := closure.Metadata["O"].Value["object_id"].(float64)
		if !ok || token.VMScope() != byScope[int(scopeID)] {
			return nil, fmt.Errorf("Go closure captured scope identity mismatch at sequence %d", seq)
		}
		if prior, ok := functions[closure.ObjectID]; ok && prior.Object != function {
			return nil, fmt.Errorf("Go closure ID reused for another function")
		}
		functions[closure.ObjectID] = value
		captured[closure.ObjectID] = token.VMScope()
	}
	invocations := 0
	for _, f := range expectedFrames {
		calleeID := f.ScopeFields["T"].Value.ObjectID
		if calleeID == 0 {
			continue
		}
		frame := byFrame[f.FrameID]
		if frame.Scope.Callee.Object != functions[calleeID].Object || frame.Scope.Parent != captured[calleeID] {
			return nil, fmt.Errorf("Go invoked closure/captured scope mismatch in frame %d", f.FrameID)
		}
		callerID := f.ScopeFields["R"].Value.ObjectID
		var expectedCaller *vm.LiveControlFrame
		for _, parent := range expectedFrames {
			if parent.RegisterObjectID == callerID {
				expectedCaller = byFrame[parent.FrameID]
			}
		}
		if expectedCaller == nil || frame.Scope.Caller != expectedCaller {
			return nil, fmt.Errorf("Go caller identity mismatch in frame %d", f.FrameID)
		}
		invocations++
	}
	return map[string]any{"frames_checked": len(expectedFrames), "closures_checked": len(closures), "invocations_checked": invocations, "all_observed_identity_links_match": true, "limitation": "Concrete Go function, self, entry/key, captured-scope and caller identities match this original bootstrap graph. VM-owned metadata is inspected after this run; arbitrary heap and other execution paths remain open. No captured object is injected into execution."}, nil
}
