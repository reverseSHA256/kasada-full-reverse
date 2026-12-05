package vm

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"testing"
)

// A controlled Go realm for the original closure observations. These objects
// model only the functions and ordinary records installed by that probe.
func executeClosureFixture(op int, mode string, plan LiveClosurePlan, layouts ...*LiveVMLayout) map[string]any {
	var layout *LiveVMLayout
	if len(layouts) > 0 {
		layout = layouts[0]
	}
	prim := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	events, outputs, details, invocations := []string{}, []any{}, []any{}, []any{}
	object := func(label string) *callTestObject {
		return &callTestObject{label: label, values: map[string]LiveValue{}, events: &events, quietWrites: true}
	}
	global, subject, parentValue, scopeValue := object("global"), object("target-object"), object("parent-scope"), object("child-scope")
	parent := &LiveScope{}
	scope := &LiveScope{Parent: parent, DispatchKey: str("alpha")}
	original := &LiveControlFrame{PC: prim(17), Scope: scope, Result: str("old-result")}
	swapped := &LiveControlFrame{PC: prim(999), Scope: scope, Result: str("swapped-result")}
	state := &LiveControlState{Frame: original, Layout: layout}
	registry := [][2]LiveValue{{prim(123), str("alpha")}, {prim(456), str("beta")}}
	switch mode {
	case "undefined-dispatch":
		scope.DispatchKey = LivePrimitive(Undefined())
	case "null-dispatch":
		scope.DispatchKey = LivePrimitive(Null())
		registry = [][2]LiveValue{{prim(123), scope.DispatchKey}}
	case "zero-dispatch":
		scope.DispatchKey = prim(0)
		registry = [][2]LiveValue{{prim(123), prim(0)}}
	case "null-registry":
		registry = nil
	case "duplicate-registry":
		registry = [][2]LiveValue{{prim(123), str("alpha")}, {prim(456), str("alpha")}}
	}
	state.Registry = LiveValue{Object: object("")}
	if mode == "null-registry" {
		state.Registry = LivePrimitive(Null())
	}
	args := []LiveValue{prim(100), str("named"), prim(2)}
	if op == 10 {
		args = append(args, prim(91))
	}
	if op == 137 {
		args = append([]LiveValue{prim(91)}, args...)
	}
	position := 0
	var created *callTestObject
	scopeName := func(s *LiveScope) string {
		if s == nil {
			return "null"
		}
		if s == scope {
			return "child-scope"
		}
		if s == parent {
			return "parent-scope"
		}
		return "undefined"
	}
	snapshot := func(f *LiveControlFrame) map[string]any {
		values := []any{}
		for _, value := range f.Args {
			values = append(values, callWire(value))
		}
		count := 0
		if record, ok := f.Arguments.Object.(*liveControlRecord); ok {
			count = int(liveRecordLength(record))
		}
		return map[string]any{"pc": callWire(f.PC), "result": callWire(f.Result), "this_value": callWire(f.Scope.This), "parent_scope": scopeName(f.Scope.Parent), "callee": callWire(f.Scope.Callee), "dispatch_key": callWire(f.Scope.DispatchKey), "argument_count": count, "arguments": values}
	}
	factory := func(name string, length int, body func(LiveValue, []LiveValue) (LiveValue, error)) (LiveValue, error) {
		function := object("function")
		function.values["name"], function.values["length"] = str(name), prim(float64(length))
		function.call = func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
			if liveNullish(receiver) {
				receiver = LiveValue{Object: global}
			}
			return body(receiver, args)
		}
		return LiveValue{Object: function}, nil
	}
	objectGlobal := object("")
	define := object("")
	define.call = func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		key := callKey(args[1])
		if mode == "define-throw" {
			events = append(events, "define-throw")
			return LiveValue{}, callSentinel()
		}
		if mode == "define-second-throw" || mode == "define-mutates-dispatch" {
			events = append(events, "define:"+key)
		}
		if mode == "define-second-throw" && key == "name" {
			return LiveValue{}, callSentinel()
		}
		if mode == "define-mutates-dispatch" {
			scope.DispatchKey = str("beta")
		}
		value, err := liveField(args[2], "value")
		if err != nil {
			return LiveValue{}, err
		}
		if err = args[0].Object.Set(args[1], value); err != nil {
			return LiveValue{}, err
		}
		return args[0], nil
	}
	objectGlobal.values["defineProperty"] = LiveValue{Object: define}
	arrayGlobal, from := object(""), object("")
	mapped := []LiveValue{}
	from.call = func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		if mode == "array-from-throw" {
			events = append(events, "array-from-throw")
			return LiveValue{}, callSentinel()
		}
		events = append(events, "new-array:undefined")
		mapped = nil
		for i, pair := range registry {
			entry := object("")
			entry.values["0"], entry.values["1"] = pair[0], pair[1]
			reverse := object("")
			reverse.call = func(_ LiveValue, _ []LiveValue) (LiveValue, error) {
				entry.values["0"], entry.values["1"] = entry.values["1"], entry.values["0"]
				return LiveValue{Object: entry}, nil
			}
			entry.values["reverse"] = LiveValue{Object: reverse}
			value, err := liveInvoke(args[1], LivePrimitive(Undefined()), []LiveValue{{Object: entry}, prim(float64(i))})
			if err != nil {
				return LiveValue{}, err
			}
			mapped = append(mapped, value)
		}
		return LiveValue{Object: object("")}, nil
	}
	arrayGlobal.values["from"] = LiveValue{Object: from}
	mapGlobal := object("")
	mapGlobal.construct = func(_ []LiveValue) (LiveValue, error) {
		mapping, get := object(""), object("")
		get.call = func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			result := LivePrimitive(Undefined())
			for _, pair := range mapped {
				key, err := liveField(pair, "0")
				if err != nil {
					return LiveValue{}, err
				}
				match, err := liveStrictEqual(key, args[0])
				if err != nil {
					return LiveValue{}, err
				}
				if match {
					result, err = liveField(pair, "1")
					if err != nil {
						return LiveValue{}, err
					}
				}
			}
			return result, nil
		}
		mapping.values["get"] = LiveValue{Object: get}
		return LiveValue{Object: mapping}, nil
	}
	h := LiveHandlerIO{
		Read: func(kind string) (LiveValue, error) {
			events = append(events, "read:"+kind)
			if position >= len(args) {
				return LiveValue{}, &LiveThrown{Value: str("fixture-underflow")}
			}
			value := args[position]
			position++
			if mode == "read-throw" && position == len(args) {
				return LiveValue{}, callSentinel()
			}
			if mode == "jump-reader-swap" && op == 10 && position == len(args) {
				state.Frame = swapped
			}
			return value, nil
		},
		Store: func(value LiveValue) error {
			events = append(events, "store:"+callWire(value))
			outputs = append(outputs, callWire(value))
			details = append(details, nil)
			created = value.Object.(*callTestObject)
			created.label = "created-function"
			if mode == "store-throw" {
				return callSentinel()
			}
			if mode == "store-swaps-frame" {
				state.Frame = swapped
			}
			return nil
		},
		Scope: func() (*LiveScope, error) {
			events = append(events, "scope")
			if mode == "null-scope" {
				return nil, nil
			}
			return scope, nil
		},
		Literal: func(array bool) (LiveValue, error) { return LiveValue{Object: object("")}, nil },
		ResolveGlobal: func(name string) (LiveValue, error) {
			switch name {
			case "Object":
				return LiveValue{Object: objectGlobal}, nil
			case "Array":
				return LiveValue{Object: arrayGlobal}, nil
			case "Map":
				return LiveValue{Object: mapGlobal}, nil
			}
			return LiveValue{}, fmt.Errorf("unsupported test realm global %s", name)
		},
		Closures: &LiveClosureRuntime{MetadataKey: str("metadata"), NewFunction: factory, ScopeValue: func(s *LiveScope) LiveValue {
			if s == nil {
				return LivePrimitive(Null())
			}
			if s == scope {
				return LiveValue{Object: scopeValue}
			}
			return LiveValue{Object: parentValue}
		},
			Run: func(invocation *LiveControlState) error {
				events = append(events, "vm-run")
				invocations = append(invocations, snapshot(invocation.Frame))
				if mode == "invoke-throw" {
					return callSentinel()
				}
				if mode == "invoke-frame-replace" {
					invocation.Frame = &LiveControlFrame{PC: prim(0), Scope: invocation.Frame.Scope, Result: prim(47)}
				} else {
					invocation.Frame.Result = prim(42)
				}
				return nil
			}},
	}
	err := plan.Execute(h, state, [4]LiveValue{{Object: global}})
	if err == nil && created != nil {
		switch mode {
		case "capture-mutated":
			scope.DispatchKey = str("changed")
			fallthrough
		case "invoke-created", "null-scope", "invoke-throw", "invoke-frame-replace", "invoke-twice":
			var result LiveValue
			result, err = created.Call(LivePrimitive(Undefined()), []LiveValue{prim(7), prim(9)})
			if err == nil {
				events = append(events, "closure-result:"+callWire(result))
			}
			if err == nil && mode == "invoke-twice" {
				result, err = created.Call(LiveValue{Object: subject}, []LiveValue{prim(11)})
				if err == nil {
					events = append(events, "closure-result:"+callWire(result))
				}
			}
		}
	}
	errorText := ""
	if err != nil {
		if thrown, ok := err.(*LiveThrown); ok {
			errorText = callWire(thrown.Value)
		} else {
			errorText = "Go error: " + err.Error()
		}
	}
	var closure any
	if created != nil {
		md := created.values["metadata"]
		entry, _ := layout.field(md, "X")
		parent, _ := layout.field(md, "O")
		self, _ := layout.field(md, "u")
		dispatch, _ := layout.field(md, "I")
		closure = map[string]any{"name": created.values["name"].Primitive.Str, "length": created.values["length"].Primitive.Num, "entry": callWire(entry), "parent": callWire(parent), "self": self.Object == created, "dispatch_key": callWire(dispatch)}
	}
	active := "original"
	if state.Frame == swapped {
		active = "swapped"
	}
	return map[string]any{"opcode": op, "mode": mode, "events": events, "outputs": outputs, "output_details": details, "error": errorText, "returned": "undefined", "active": active, "frame": snapshot(state.Frame), "original_result": callWire(original.Result), "original_pc": callWire(original.PC), "closure": closure, "invocations": invocations, "slot_present": false, "property_present": true}
}

func TestLiveClosuresMatchOriginalRuntimes(t *testing.T) {
	b, err := os.ReadFile("testdata/liveclosures-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Handlers []struct {
			Opcode int
			Source string
			Cases  []map[string]any
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Handlers) != 3 {
		t.Fatal("expected three source-bound closure handlers")
	}
	count := 0
	for _, handler := range fixture.Handlers {
		plan, ok := CompileLiveClosure(handler.Source)
		if !ok {
			t.Fatalf("uncompiled closure %d", handler.Opcode)
		}
		unified, ok := CompileLiveHandler(handler.Source)
		if !ok || unified.Family() != "closures-with-host" {
			t.Fatal("missing unified closure plan")
		}
		for _, want := range handler.Cases {
			count++
			mode := want["mode"].(string)
			t.Run(strconv.Itoa(handler.Opcode)+"/"+mode, func(t *testing.T) {
				got := executeClosureFixture(handler.Opcode, mode, plan)
				b, _ := json.Marshal(got)
				var normalized map[string]any
				_ = json.Unmarshal(b, &normalized)
				if !reflect.DeepEqual(normalized, want) {
					wb, _ := json.Marshal(want)
					t.Fatalf("Go: %s\nOriginal: %s", b, wb)
				}
			})
		}
	}
	if count != 58 {
		t.Fatalf("expected 58 original closure cases, got %d", count)
	}
}
