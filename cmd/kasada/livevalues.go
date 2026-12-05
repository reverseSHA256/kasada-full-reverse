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
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func observedPrimitive(o *vm.LiveObservedValue, pool [][]uint16) (vm.Value, bool, error) {
	if o == nil {
		return vm.Value{}, false, nil
	}
	switch o.Type {
	case "undefined":
		return vm.Undefined(), true, nil
	case "null":
		return vm.Null(), true, nil
	case "boolean":
		var b bool
		err := json.Unmarshal(o.Value, &b)
		return vm.Bool(b), true, err
	case "string":
		if o.ID < 0 || o.ID >= len(pool) {
			return vm.Value{}, false, fmt.Errorf("missing observed string ID %d", o.ID)
		}
		return vm.String(vm.UTF16String(pool[o.ID])), true, nil
	case "number":
		var n float64
		switch o.Special {
		case "nan":
			n = math.NaN()
		case "infinity":
			n = math.Inf(1)
		case "-infinity":
			n = math.Inf(-1)
		case "-0":
			n = math.Copysign(0, -1)
		case "":
			if err := json.Unmarshal(o.Value, &n); err != nil {
				return vm.Value{}, false, err
			}
		default:
			return vm.Value{}, false, fmt.Errorf("unknown observed number encoding")
		}
		return vm.Number(n), true, nil
	case "function", "object", "symbol", "bigint":
		return vm.Value{}, false, nil
	default:
		return vm.Value{}, false, fmt.Errorf("unknown observed value type %q", o.Type)
	}
}

type liveValueAudit struct {
	Pool                            [][]uint16
	Plans                           map[int]vm.LivePrimitivePlan
	Effects                         map[int][]vm.LiveHandlerEffect
	Compared, Nonprimitive, Missing int
	Issues                          []string
	PropertyEvents                  []map[string]any
	Calls                           []map[string]any
	Frames                          []json.RawMessage
	NativeCalls                     []json.RawMessage
	NativeCallCount                 int
	NativeApply                     *vm.LiveObservedValue
	BinaryCaptures                  []json.RawMessage
	Definitions                     map[int]observedDefinition
}
type observedDefinition struct {
	DecodedInputs                                      []vm.LiveRead
	Sequence, PC, Handler, FrameID, ScopeID, ReadIndex int
	Inputs                                             []vm.LiveTraceRead
}

func wireObject(v any) *vm.LiveObservedValue { w, _ := v.(*vm.LiveObservedValue); return w }
func isObservedObject(w *vm.LiveObservedValue) bool {
	return w != nil && (w.Type == "object" || w.Type == "function")
}

// Paths are derived aliases joined by exact opaque identity, not assertions
// that properties are immutable or that every access handler was recognized.
func (a *liveValueAudit) provenance(bodyPath, out string) error {
	identifier := regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]{0,79}$`)
	paths := map[int]map[string]bool{}
	type bindingKey struct{ target, owner int }
	methodBindings := map[bindingKey]map[string]int{}
	globalFunctions := map[int]map[string]int{}
	add := func(w *vm.LiveObservedValue, path string) bool {
		if w == nil || w.Type != "object" && w.Type != "function" || w.ID <= 0 || len(path) > 180 {
			return false
		}
		if paths[w.ID] == nil {
			paths[w.ID] = map[string]bool{}
		}
		m := paths[w.ID]
		if len(m) >= 3 || m[path] {
			return false
		}
		m[path] = true
		return true
	}
	for _, e := range a.PropertyEvents {
		op, _ := e["operation"].(string)
		key, _ := e["key"].(string)
		if op == "global" {
			add(wireObject(e["result"]), "window")
		}
		if op == "global-get" && identifier.MatchString(key) {
			add(wireObject(e["result"]), "window."+key)
		}
		value := wireObject(e["result"])
		if value == nil || value.Type != "function" || !identifier.MatchString(key) {
			continue
		}
		sequence, _ := e["sequence"].(int)
		if op == "global-get" {
			if globalFunctions[value.ID] == nil {
				globalFunctions[value.ID] = map[string]int{}
			}
			path := "window." + key
			if previous, exists := globalFunctions[value.ID][path]; !exists || sequence < previous {
				globalFunctions[value.ID][path] = sequence
			}
		}
		owner := wireObject(e["owner"])
		if op == "get" && isObservedObject(owner) {
			binding := bindingKey{value.ID, owner.ID}
			if methodBindings[binding] == nil {
				methodBindings[binding] = map[string]int{}
			}
			if previous, exists := methodBindings[binding][key]; !exists || sequence < previous {
				methodBindings[binding][key] = sequence
			}
		}
	}
	for pass := 0; pass < 8; pass++ {
		changed := false
		for _, e := range a.PropertyEvents {
			if e["operation"] != "get" {
				continue
			}
			key, _ := e["key"].(string)
			if !identifier.MatchString(key) {
				continue
			}
			owner := wireObject(e["owner"])
			if !isObservedObject(owner) {
				continue
			}
			for p := range paths[owner.ID] {
				if add(wireObject(e["result"]), p+"."+key) {
					changed = true
				}
			}
		}
		for _, c := range a.Calls {
			target := wireObject(c["target"])
			if !isObservedObject(target) {
				continue
			}
			result := wireObject(c["result"])
			if c["kind"] == "construct" {
				for p := range paths[target.ID] {
					if add(result, "new "+p+"()") {
						changed = true
					}
				}
				continue
			}
			sequence, _ := c["sequence"].(int)
			for path, observed := range globalFunctions[target.ID] {
				if observed <= sequence && add(result, path+"()") {
					changed = true
				}
			}
			receiver := wireObject(c["receiver"])
			if !isObservedObject(receiver) {
				continue
			}
			// A shared method value (e.g. Array.prototype.slice) does not carry
			// its original owner's identity into a call on another receiver.
			for key, observed := range methodBindings[bindingKey{target.ID, receiver.ID}] {
				if observed > sequence {
					continue
				}
				for path := range paths[receiver.ID] {
					if add(result, path+"."+key+"()") {
						changed = true
					}
				}
			}
		}
		if !changed {
			break
		}
	}
	type site struct {
		PC          int            `json:"pc"`
		Path        string         `json:"path"`
		Operation   string         `json:"operation"`
		Count       int            `json:"count"`
		ResultTypes map[string]int `json:"result_types"`
	}
	fields := map[string]*site{}
	for _, e := range a.PropertyEvents {
		op, _ := e["operation"].(string)
		key, _ := e["key"].(string)
		if (op != "get" && op != "global-get") || !identifier.MatchString(key) {
			continue
		}
		owners := map[string]bool{}
		if op == "global-get" {
			owners["window"] = true
		} else if w := wireObject(e["owner"]); isObservedObject(w) {
			owners = paths[w.ID]
		}
		for p := range owners {
			path := p + "." + key
			pc, _ := e["pc"].(int)
			k := fmt.Sprintf("%d:%s", pc, path)
			if fields[k] == nil {
				fields[k] = &site{PC: pc, Path: path, Operation: op, ResultTypes: map[string]int{}}
			}
			s := fields[k]
			s.Count++
			if w := wireObject(e["result"]); w != nil {
				s.ResultTypes[w.Type]++
			}
		}
	}
	ordered := []*site{}
	for _, s := range fields {
		ordered = append(ordered, s)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Path == ordered[j].Path {
			return ordered[i].PC < ordered[j].PC
		}
		return ordered[i].Path < ordered[j].Path
	})
	if err := writeJSON(filepath.Join(out, "field-provenance.json"), map[string]any{"sites": ordered, "named_objects": len(paths), "limitation": "Derived aliases from exact runtime object identities in recognized access handlers. Properties may be mutable and aliases are capped at three per object; absence is unknown."}); err != nil {
		return err
	}
	if err := a.configurationProvenance(out, paths); err != nil {
		return err
	}
	body, err := os.ReadFile(bodyPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	matches := []int{}
	for i, u := range a.Pool {
		if bytes.Equal([]byte(vm.UTF16String(u)), body) {
			matches = append(matches, i)
		}
	}
	return writeJSON(filepath.Join(out, "payload-provenance.json"), map[string]any{"body_sha256": digest(body), "body_bytes": len(body), "body_is_json": json.Valid(body), "exact_runtime_string_ids": matches, "limitation": "Exact byte equality identifies runtime strings; it alone does not identify the transform, source fields or complete call chain."})
}

func (a *liveValueAudit) observe(index int, source string, step vm.LiveTraceStep, decoded vm.LiveInstruction) error {
	previousEvents := len(a.PropertyEvents)
	defer func() {
		for i := previousEvents; i < len(a.PropertyEvents); i++ {
			a.PropertyEvents[i]["frame_id"] = step.FrameID
			a.PropertyEvents[i]["scope_id"] = step.ScopeID
		}
	}()
	if a.Definitions == nil {
		a.Definitions = map[int]observedDefinition{}
	}
	for i, r := range step.Reads {
		if r.Kind == "destination" && isObservedObject(r.Observed) {
			id := r.Observed.ID
			if _, seen := a.Definitions[id]; !seen {
				a.Definitions[id] = observedDefinition{Sequence: step.Sequence, PC: step.PC, Handler: index, FrameID: step.FrameID, ScopeID: step.ScopeID, ReadIndex: i, Inputs: append([]vm.LiveTraceRead{}, step.Reads[:i]...), DecodedInputs: append([]vm.LiveRead{}, decoded.Reads[:i]...)}
			}
		}
	}
	if len(step.Reads) >= 3 && strings.Contains(source, "else n.R[2]=") {
		n := len(step.Reads)
		a.Calls = append(a.Calls, map[string]any{"sequence": step.Sequence, "pc": step.PC, "frame_id": step.FrameID, "kind": "apply", "receiver": step.Reads[n-3].Observed, "target": step.Reads[n-2].Observed, "argument_array": step.Reads[n-1].Observed, "result": step.CallResult, "frame_switched": step.FrameSwitched, "handler_threw": step.HandlerThrew})
	}
	for _, candidate := range []struct {
		source string
		args   int
		kind   string
	}{
		{"function(n,e,a,v,i,o){var v=e(n);a(n,v())}", 0, "direct"},
		{"function(n,e,a,v,i,o){var v=e(n),i=e(n);a(n,v(i))}", 1, "direct"},
		{"function(n,e,a,v,i,o){var v=e(n),i=e(n),o=e(n);a(n,v(i,o))}", 2, "direct"},
		{"function(n,e,a,v,i,o){var v=e(n),i=e(n),o=e(n),r=e(n);a(n,v(i,o,r))}", 3, "direct"},
		{"function(n,e,a,v,i,o){var v=e(n),i=e(n).slice();i.unshift(void 0),a(n,new(Function.bind.apply(v,i)))}", 1, "construct"},
	} {
		if source == candidate.source && len(step.Reads) == candidate.args+2 {
			args := []*vm.LiveObservedValue{}
			for i := 0; i < candidate.args; i++ {
				args = append(args, step.Reads[i+1].Observed)
			}
			a.Calls = append(a.Calls, map[string]any{"sequence": step.Sequence, "pc": step.PC, "frame_id": step.FrameID, "kind": candidate.kind, "target": step.Reads[0].Observed, "arguments": args, "result": step.Reads[len(step.Reads)-1].Observed, "handler_threw": step.HandlerThrew})
		}
	}
	if p, ok := a.Plans[index]; ok {
		if len(step.Reads) != len(p.Reads)+1 {
			a.Missing++
			return nil
		}
		values := []vm.Value{}
		for _, r := range step.Reads {
			v, primitive, err := observedPrimitive(r.Observed, a.Pool)
			if err != nil {
				return err
			}
			if !primitive {
				if r.Observed == nil {
					a.Missing++
				} else {
					a.Nonprimitive++
				}
				return nil
			}
			values = append(values, v)
		}
		got, err := p.Evaluate(values[:len(values)-1])
		if err != nil {
			return err
		}
		if !vm.SameValue(got, values[len(values)-1]) {
			a.Issues = append(a.Issues, fmt.Sprintf("sequence %d PC %d handler %d primitive result differs", step.Sequence, step.PC, index))
		}
		a.Compared++
		return nil
	}
	if effects := a.Effects[index]; len(effects) > 0 {
		for _, effect := range effects {
			n := effect.ReadCount
			owner, key, result := -1, -1, -1
			operation := ""
			switch effect.Kind {
			case "property_get":
				owner, key, result = n-2, n-1, n
				operation = "get"
			case "property_set":
				owner, key, result = n-3, n-2, n-1
				operation = "set"
			default:
				return fmt.Errorf("unknown original property effect")
			}
			if owner < 0 || result >= len(step.Reads) {
				continue
			}
			k := step.Reads[key].Observed
			if k == nil {
				continue
			}
			text := ""
			numeric := false
			if k.Type == "string" {
				if k.ID < 0 || k.ID >= len(a.Pool) {
					return fmt.Errorf("missing original effect string")
				}
				text = vm.UTF16String(a.Pool[k.ID])
			} else if k.Type == "number" {
				v, ok, err := observedPrimitive(k, a.Pool)
				if err != nil {
					return err
				}
				if !ok || v.Num < 0 || v.Num > 1000000 || v.Num != math.Trunc(v.Num) {
					continue
				}
				text = vm.FormatNumber(v.Num)
				numeric = true
			} else {
				continue
			}
			if len(text) > 120 || strings.ContainsAny(text, "\x00\r\n") {
				continue
			}
			a.PropertyEvents = append(a.PropertyEvents, map[string]any{"sequence": step.Sequence, "pc": step.PC, "handler": index, "operation": operation, "key": text, "numeric_key": numeric, "owner": step.Reads[owner].Observed, "result": step.Reads[result].Observed, "authority": "original controlled effect probe"})
		}
		return nil
	}
	// Recognize complete, straight-line access-only handlers. Keep native
	// getters/setters as observed effects; never simulate them to obtain values.
	body := strings.TrimPrefix(source, "function(n,e,a,v,i,o){")
	if body == source || !strings.HasSuffix(body, "}") {
		return nil
	}
	body = strings.TrimSuffix(body, "}")
	type action struct {
		kind   string
		offset int
	}
	actions := []action{}
	offset := 0
	for _, loop := range []struct {
		source string
		count  int
	}{
		{"for(var a=0;a<3;a++)e(n)[e(n)]=e(n)", 3},
		{"for(var a=0;a<4;a++)e(n)[e(n)]=e(n)", 4},
		{"for(var a=0;a<5;a++)e(n)[e(n)]=e(n)", 5},
	} {
		if body == loop.source {
			body = strings.Repeat("e(n)[e(n)]=e(n);", loop.count)
		}
	}
	for body != "" {
		matched := false
		for _, pattern := range []struct {
			text, kind string
			reads      int
		}{
			{"a(n,e(n)[e(n)])", "get", 3}, {"e(n)[e(n)]=e(n)", "set", 3},
			{"a(n,i[0][e(n)])", "global-get", 2}, {"a(n,i[0])", "global", 1},
			{"a(n,new Array(e(n)))", "array", 2}, {"a(n,e(n))", "move", 2},
		} {
			if strings.HasPrefix(body, pattern.text) {
				actions = append(actions, action{pattern.kind, offset})
				offset += pattern.reads
				body = strings.TrimLeft(body[len(pattern.text):], ",;")
				matched = true
				break
			}
		}
		if !matched {
			return nil
		}
	}
	if offset != len(step.Reads) {
		return nil
	}
	for _, act := range actions {
		if act.kind != "get" && act.kind != "set" && act.kind != "global-get" && act.kind != "global" && act.kind != "array" {
			continue
		}
		if act.kind == "global" {
			a.PropertyEvents = append(a.PropertyEvents, map[string]any{"sequence": step.Sequence, "pc": step.PC, "handler": index, "operation": "global", "key": "window", "result": step.Reads[act.offset].Observed})
			continue
		}
		if act.kind == "array" {
			a.PropertyEvents = append(a.PropertyEvents, map[string]any{"sequence": step.Sequence, "pc": step.PC, "handler": index, "operation": "array", "length": step.Reads[act.offset].Observed, "result": step.Reads[act.offset+1].Observed})
			continue
		}
		i := act.offset
		key := i + 1
		if act.kind == "global-get" {
			key = i
		}
		k := step.Reads[key].Observed
		if k == nil || k.Type != "string" && k.Type != "number" {
			continue
		}
		if k.Type == "string" && (k.ID < 0 || k.ID >= len(a.Pool)) {
			return fmt.Errorf("property key has invalid string ID")
		}
		keyText := ""
		numericKey := false
		if k.Type == "string" {
			keyText = vm.UTF16String(a.Pool[k.ID])
		} else {
			p, ok, err := observedPrimitive(k, a.Pool)
			if err != nil {
				return err
			}
			if !ok || p.Num < 0 || p.Num > 1000000 || p.Num != math.Trunc(p.Num) {
				continue
			}
			keyText = vm.FormatNumber(p.Num)
			numericKey = true
		}
		// Export names useful for field provenance, not opaque values. Full
		// primitive snapshots remain only in private ignored original chunks.
		if len(keyText) > 120 || strings.ContainsAny(keyText, "\x00\r\n") {
			continue
		}
		event := map[string]any{"sequence": step.Sequence, "pc": step.PC, "handler": index, "operation": act.kind, "key": keyText, "numeric_key": numericKey}
		if act.kind == "global-get" {
			event["owner"] = "window"
			event["result"] = step.Reads[i+1].Observed
		} else {
			event["owner"] = step.Reads[i].Observed
			event["result"] = step.Reads[i+2].Observed
		}
		a.PropertyEvents = append(a.PropertyEvents, event)
	}
	return nil
}
