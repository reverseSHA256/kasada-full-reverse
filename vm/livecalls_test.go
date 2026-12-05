package vm

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// These Go objects model the same labelled, controlled native boundaries used
// by the original-code probes. They are test hosts, not browser API substitutes.
type callTestObject struct {
	layout                         *LiveVMLayout
	label, mode, regexp, errorName string
	values                         map[string]LiveValue
	events                         *[]string
	call                           func(LiveValue, []LiveValue) (LiveValue, error)
	construct                      func([]LiveValue) (LiveValue, error)
	metadata                       LiveValue
	metadataReads                  int
	applyValue, customApply        LiveValue
	array                          bool
	length                         int
	prototype                      LiveValue
	quietWrites                    bool
}

func callWire(v LiveValue) string {
	if v.Symbol != nil {
		return "symbol:Symbol(" + v.Symbol.Description() + ")"
	}
	if v.Object != nil {
		o := v.Object.(*callTestObject)
		if o.label != "" {
			return o.label
		}
		if o.errorName != "" {
			return "error:" + o.errorName
		}
		if o.regexp != "" {
			return "regexp:" + o.regexp
		}
		return "object"
	}
	p := v.Primitive
	switch p.Kind {
	case KindUndefined:
		return "undefined"
	case KindNull:
		return "null"
	case KindString:
		return "string:" + p.Str
	case KindBoolean:
		return "boolean:" + p.Source()
	case KindNumber:
		return "number:" + p.Source()
	}
	panic("fixture primitive kind")
}
func callKey(v LiveValue) string {
	if v.Symbol != nil {
		return "Symbol(" + v.Symbol.Description() + ")"
	}
	if v.Object != nil {
		panic("fixture object key")
	}
	return toString(v.Primitive)
}
func (o *callTestObject) event(s string) { *o.events = append(*o.events, s) }
func callSentinel() error                { return &LiveThrown{Value: LivePrimitive(Number(53))} }
func (o *callTestObject) Get(k LiveValue) (LiveValue, error) {
	key := callKey(k)
	name := ""
	switch o.label {
	case "target-object":
		name = "target"
	case "parent", "child":
		name = o.label
	case "target-function":
		name = "function"
	case "argument-list":
		name = "arguments"
	case "instance-constructor":
		name = "constructor"
	}
	if name != "" {
		o.event("get:" + name + ":" + key)
	}
	if o.label == "target-object" && o.mode == "get-throw" {
		return LiveValue{}, callSentinel()
	}
	if o.label == "instance-constructor" && o.mode == "has-instance-throw" && k.Symbol == LiveHasInstanceKey().Symbol {
		return LiveValue{}, callSentinel()
	}
	if o.label == "target-function" {
		if key == "metadata" {
			o.metadataReads++
			switch o.mode {
			case "vm", "vm-empty", "vm-mapping":
				return o.metadata, nil
			case "metadata-flips":
				if o.metadataReads == 1 {
					return o.metadata, nil
				}
				return o.layout.record(map[string]LiveValue{"u": LivePrimitive(Null())}), nil
			}
		}
		if key == "apply" {
			if o.mode == "custom-apply" {
				return o.customApply, nil
			}
			return o.applyValue, nil
		}
	}
	return o.values[key], nil
}
func (o *callTestObject) Set(k, v LiveValue) error {
	key := callKey(k)
	if o.quietWrites {
		o.values[key] = v
		return nil
	}
	name := "target"
	if o.label == "parent" || o.label == "child" {
		name = o.label
	}
	o.event("set:" + name + ":" + key + ":" + callWire(v))
	o.values[key] = v
	return nil
}
func (o *callTestObject) Has(k LiveValue) (bool, error) {
	key := callKey(k)
	name := "target"
	if o.label == "parent" || o.label == "child" {
		name = o.label
	}
	o.event("has:" + name + ":" + key)
	if o.mode == "has-throw" {
		return false, callSentinel()
	}
	_, ok := o.values[key]
	return ok, nil
}
func (o *callTestObject) Delete(k LiveValue) (bool, error) {
	key := callKey(k)
	o.event("delete:target:" + key)
	if o.mode == "delete-throw" {
		return false, callSentinel()
	}
	if o.mode == "delete-locked" {
		return false, nil
	}
	delete(o.values, key)
	return true, nil
}
func (o *callTestObject) Call(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if o.call == nil {
		return LiveValue{}, fmt.Errorf("fixture object is not callable")
	}
	return o.call(receiver, args)
}
func (o *callTestObject) Construct(args []LiveValue) (LiveValue, error) {
	if o.construct == nil {
		return LiveValue{}, fmt.Errorf("fixture object is not constructable")
	}
	return o.construct(args)
}
func (o *callTestObject) GetPrototypeOf() (LiveValue, error) {
	if !liveDefined(o.prototype) {
		return LivePrimitive(Null()), nil
	}
	return o.prototype, nil
}

func executeCallFixture(op int, mode string, plan LiveCallPlan, layouts ...*LiveVMLayout) map[string]any {
	var layout *LiveVMLayout
	if len(layouts) > 0 {
		layout = layouts[0]
	}
	prim := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	events := []string{}
	outputs := []any{}
	details := []any{}
	object := func(name string) *callTestObject {
		return &callTestObject{layout: layout, label: name, mode: mode, values: map[string]LiveValue{}, events: &events}
	}
	parentSlots, childSlots, subject := object("parent"), object("child"), object("target-object")
	if mode != "missing-scope" {
		parentSlots.values["5"] = prim(11)
	}
	subject.values["x"] = prim(7)
	parent := &LiveScope{Slots: parentSlots, DispatchKey: str("alpha")}
	scope := &LiveScope{Slots: childSlots, Parent: parent, DispatchKey: str("alpha")}
	original := &LiveControlFrame{PC: prim(17), Scope: scope, Result: str("old-result")}
	state := &LiveControlState{Frame: original, Layout: layout}
	swapped := &LiveControlFrame{PC: prim(999), Scope: scope, Result: str("swapped-result")}
	parentMarker := object("parent-scope")
	target := object("target-function")
	target.call = func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
		events = append(events, "proxy-call:"+callWire(receiver))
		parts := []string{}
		for _, arg := range args {
			parts = append(parts, callWire(arg))
		}
		events = append(events, "native-call:"+callWire(receiver)+":"+strings.Join(parts, ","))
		if mode == "call-throw" {
			return LiveValue{}, callSentinel()
		}
		if mode == "reenter-swap" {
			state.Frame = swapped
		}
		return prim(42), nil
	}
	target.metadata = layout.record(map[string]LiveValue{"X": prim(100), "O": {Object: parentMarker}, "I": prim(123), "u": {Object: target}})
	applyMethod := object("apply-method")
	applyMethod.call = func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
		return LiveApply(receiver, args[0], args[1], 0)
	}
	target.applyValue = LiveValue{Object: applyMethod}
	customApply := object("custom-apply")
	customApply.call = func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
		events = append(events, "custom-apply:"+callWire(receiver)+":"+callWire(args[0]))
		return prim(43), nil
	}
	target.customApply = LiveValue{Object: customApply}
	list := object("argument-list")
	length := 2.
	if mode == "vm-empty" {
		length = 0
	}
	list.values["length"] = prim(length)
	list.values["0"] = prim(31)
	list.values["1"] = prim(37)
	mapGet := object("registry-get")
	mapGet.call = func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
		events = append(events, "map-get:"+callWire(args[0]))
		if args[0].Primitive.Kind == KindNumber && args[0].Primitive.Num == 123 {
			return str("alpha"), nil
		}
		return LivePrimitive(Undefined()), nil
	}
	state.Registry = liveRecord(map[string]LiveValue{"get": {Object: mapGet}})
	fetch := object("fetch-function")
	fetch.call = func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
		if receiver.Object != nil || receiver.Primitive.Kind != KindUndefined {
			return LiveValue{}, fmt.Errorf("unbound fetch receiver was changed")
		}
		events = append(events, "fetch:"+callWire(args[0])+":global")
		if mode == "fetch-throw" {
			return LiveValue{}, callSentinel()
		}
		return LiveValue{Object: object("fetch-result")}, nil
	}
	regexp := object("regexp-constructor")
	regexp.construct = func(args []LiveValue) (LiveValue, error) {
		events = append(events, "new-regexp:"+callWire(args[0])+":"+callWire(args[1]))
		if mode == "invalid-flags" {
			return LiveValue{}, &LiveThrown{Value: LiveValue{Object: &callTestObject{errorName: "SyntaxError"}}}
		}
		return LiveValue{Object: &callTestObject{regexp: "/A/gi"}}, nil
	}
	currentRegExp := LiveValue{Object: regexp}
	functionGlobal := object("global-function")
	inputArray := object("")
	inputArray.array = true
	inputArray.length = 2
	inputArray.values["length"] = prim(2)
	inputArray.values["0"] = prim(7)
	inputArray.values["1"] = prim(9)
	sliceMethod := object("slice-method")
	sliceMethod.call = func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
		if receiver.Object != inputArray {
			return LiveValue{}, fmt.Errorf("slice receiver changed")
		}
		a, b := 7., 9.
		if mode == "custom-slice" {
			events = append(events, "custom-slice")
			a, b = 11, 13
		}
		copy := object("")
		copy.array = true
		copy.length = 2
		copy.values["0"] = prim(a)
		copy.values["1"] = prim(b)
		copy.values["length"] = prim(2)
		unshift := object("unshift-method")
		unshift.call = func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
			if receiver.Object != copy {
				return LiveValue{}, fmt.Errorf("unshift receiver changed")
			}
			copy.values["2"] = copy.values["1"]
			copy.values["1"] = copy.values["0"]
			copy.values["0"] = args[0]
			copy.values["length"] = prim(3)
			copy.length = 3
			return prim(3), nil
		}
		copy.values["unshift"] = LiveValue{Object: unshift}
		return LiveValue{Object: copy}, nil
	}
	inputArray.values["slice"] = LiveValue{Object: sliceMethod}
	constructor := object("constructor")
	constructor.construct = func(args []LiveValue) (LiveValue, error) {
		events = append(events, "construct:"+callWire(args[0])+":"+callWire(args[1])+":true")
		if mode == "construct-throw" {
			return LiveValue{}, callSentinel()
		}
		result := object("")
		if mode == "construct-return" {
			result.label = "constructed-return"
		}
		result.values["sum"] = LivePrimitive(binary("+", args[0].Primitive, args[1].Primitive))
		return LiveValue{Object: result}, nil
	}
	bind := object("bind-method")
	bind.values["apply"] = LiveValue{Object: applyMethod}
	bind.call = func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
		bound := object("bound-constructor")
		saved := append([]LiveValue{}, args[1:]...)
		bound.construct = func(extra []LiveValue) (LiveValue, error) {
			target, ok := receiver.Object.(LiveConstructable)
			if !ok {
				return LiveValue{}, fmt.Errorf("bound fixture target is not a constructor")
			}
			return target.Construct(append(append([]LiveValue{}, saved...), extra...))
		}
		return LiveValue{Object: bound}, nil
	}
	functionGlobal.values["bind"] = LiveValue{Object: bind}
	prototype := object("")
	instance := object("instance")
	instance.prototype = LiveValue{Object: prototype}
	instanceConstructor := object("instance-constructor")
	instanceConstructor.values["prototype"] = LiveValue{Object: prototype}
	hasInstance := object("has-instance-method")
	hasInstance.call = func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
		if mode == "custom-has-instance" {
			events = append(events, "has-instance:"+callWire(receiver)+":"+callWire(args[0]))
			return LivePrimitive(Bool(true)), nil
		}
		matched, err := LiveOrdinaryHasInstance(receiver, args[0])
		return LivePrimitive(Bool(matched)), err
	}
	instanceConstructor.values["Symbol(Symbol.hasInstance)"] = LiveValue{Object: hasInstance}
	args := []LiveValue{}
	prepend := func(seq string) {
		for _, s := range seq {
			switch s {
			case 'A':
				args = append(args, prim(3))
			case 'G':
				args = append(args, LiveValue{Object: subject}, str("x"))
			case 'P':
				args = append(args, LiveValue{Object: subject}, str("x"), prim(23))
			case 'L':
				args = append(args, prim(5))
			}
		}
	}
	switch op {
	case 103:
		args = []LiveValue{{Object: instance}, {Object: instanceConstructor}}
	case 116:
		args = []LiveValue{{Object: constructor}, {Object: inputArray}}
	case 51:
		prepend("P")
		args = append(args, prim(7), LiveValue{Object: target}, LiveValue{Object: list})
	case 83:
		prepend("ALP")
		args = append(args, prim(7), LiveValue{Object: target}, LiveValue{Object: list})
	case 89:
		prepend("AP")
		args = append(args, prim(7), LiveValue{Object: target}, LiveValue{Object: list})
	case 167:
		args = []LiveValue{prim(7), {Object: target}, {Object: list}}
	case 173:
		prepend("GALP")
		args = append(args, prim(7), LiveValue{Object: target}, LiveValue{Object: list})
	case 27, 155:
		key := "x"
		if mode == "absent" {
			key = "absent"
		}
		args = []LiveValue{str(key), {Object: subject}}
	case 151:
		args = []LiveValue{{Object: subject}, str("x")}
	case 72:
		args = []LiveValue{str("x"), {Object: subject}, str("x")}
	case 156:
		args = []LiveValue{str("x")}
	case 34:
		condition := 0.
		if mode == "truthy" {
			condition = 1
		}
		args = []LiveValue{prim(5), prim(31), prim(7), prim(8), prim(condition), prim(91)}
	case 50:
		args = []LiveValue{{Object: target}, prim(7), prim(11)}
	case 64:
		args = []LiveValue{{Object: target}, prim(7)}
	case 97:
		args = []LiveValue{{Object: target}, prim(7), prim(9)}
	case 163:
		args = []LiveValue{{Object: target}, prim(7), prim(9), prim(11)}
	case 186:
		args = []LiveValue{{Object: target}}
	case 122:
		flags := "gi"
		if mode == "invalid-flags" {
			flags = "gg"
		}
		args = []LiveValue{str("A"), str(flags)}
	default:
		panic("unimplemented fixture opcode")
	}
	pos := 0
	h := LiveHandlerIO{
		Read: func(kind string) (LiveValue, error) {
			events = append(events, "read:"+kind)
			if pos >= len(args) {
				return LiveValue{}, fmt.Errorf("fixture-underflow")
			}
			value := args[pos]
			pos++
			if mode == "read-throw" && pos == len(args) {
				return LiveValue{}, callSentinel()
			}
			if mode == "reader-replaces-regexp" {
				replacement := object("replacement-regexp")
				replacement.construct = func([]LiveValue) (LiveValue, error) {
					events = append(events, "replacement-regexp")
					return LiveValue{Object: &callTestObject{}}, nil
				}
				currentRegExp = LiveValue{Object: replacement}
			}
			return value, nil
		},
		Store: func(v LiveValue) error {
			value := callWire(v)
			events = append(events, "store:"+value)
			outputs = append(outputs, value)
			var detail any
			if v.Object != nil {
				if object, ok := v.Object.(*callTestObject); ok {
					if object.array {
						elements := []any{}
						for i := 0; i < object.length; i++ {
							elements = append(elements, "hole")
						}
						detail = map[string]any{"length": object.length, "elements": elements}
					} else if sum, present := object.values["sum"]; present {
						detail = map[string]any{"sum": callWire(sum)}
					}
				}
			}
			details = append(details, detail)
			return nil
		},
		Scope: func() (*LiveScope, error) { events = append(events, "scope"); return scope, nil },
		ResolveGlobal: func(name string) (LiveValue, error) {
			switch name {
			case "fetch":
				return LiveValue{Object: fetch}, nil
			case "RegExp":
				return currentRegExp, nil
			case "Function":
				return LiveValue{Object: functionGlobal}, nil
			}
			return LiveValue{}, fmt.Errorf("fixture global identifier %s", name)
		},
		ResolveArray: func() (func(LiveValue) (LiveValue, error), error) {
			return func(v LiveValue) (LiveValue, error) {
				events = append(events, "new-array:"+callWire(v))
				return LiveValue{Object: &callTestObject{array: true, length: int(v.Primitive.Num), values: map[string]LiveValue{}}}, nil
			}, nil
		},
		Literal: func(array bool) (LiveValue, error) {
			return LiveValue{Object: &callTestObject{array: array, values: map[string]LiveValue{}}}, nil
		},
		Calls: &LiveCallRuntime{MetadataKey: str("metadata"), ScopeOf: func(value LiveValue) (*LiveScope, error) {
			if value.Object == parentMarker {
				return parent, nil
			}
			return nil, fmt.Errorf("unknown fixture parent scope identity")
		}},
	}
	err := plan.Execute(h, state, [4]LiveValue{{Object: subject}})
	errorText := ""
	if err != nil {
		if thrown, ok := err.(*LiveThrown); ok {
			errorText = callWire(thrown.Value)
		} else {
			errorText = "Go error: " + err.Error()
		}
	}
	_, slotPresent := childSlots.values["5"]
	_, propertyPresent := subject.values["x"]
	active := "new"
	if state.Frame == original {
		active = "original"
	} else if state.Frame == swapped {
		active = "swapped"
	}
	argumentCount := 0
	if record, ok := state.Frame.Arguments.Object.(*liveControlRecord); ok {
		argumentCount = int(liveRecordLength(record))
	}
	arguments := []any{}
	for _, v := range state.Frame.Args {
		arguments = append(arguments, callWire(v))
	}
	parentName := "undefined"
	if state.Frame.Scope != nil && state.Frame.Scope.Parent == parent {
		parentName = "parent-scope"
	}
	frame := map[string]any{"pc": callWire(state.Frame.PC), "result": callWire(state.Frame.Result), "this_value": callWire(state.Frame.Scope.This), "parent_scope": parentName, "callee": callWire(state.Frame.Scope.Callee), "dispatch_key": callWire(state.Frame.Scope.DispatchKey), "argument_count": argumentCount, "arguments": arguments}
	return map[string]any{"opcode": op, "mode": mode, "events": events, "outputs": outputs, "output_details": details, "error": errorText, "returned": "undefined", "active": active, "frame": frame, "original_result": callWire(original.Result), "closure": nil, "invocations": []any{}, "slot_present": slotPresent, "property_present": propertyPresent}
}

func TestLiveCallsMatchOriginalRuntimes(t *testing.T) {
	b, err := os.ReadFile("testdata/livecalls-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		ExpectedResultsRuntime string            `json:"expected_results_runtime"`
		RuntimeSHA256          map[string]string `json:"runtime_sha256"`
		RuntimeExceptions      []struct {
			Runtime        string         `json:"runtime"`
			Opcode         int            `json:"opcode"`
			Mode           string         `json:"mode"`
			ChangedFields  []string       `json:"changed_fields"`
			BaselineFields map[string]any `json:"baseline_fields"`
			ObservedFields map[string]any `json:"observed_fields"`
		} `json:"runtime_exceptions"`
		Handlers []struct {
			Opcode int
			Source string
			Cases  []map[string]any
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.ExpectedResultsRuntime == "" || len(fixture.RuntimeSHA256) != 3 {
		t.Fatal("call fixture lacks explicit baseline/runtime provenance")
	}
	if len(fixture.RuntimeExceptions) != 1 {
		t.Fatalf("expected the one compiled-call runtime disagreement, got %d", len(fixture.RuntimeExceptions))
	}
	exception := fixture.RuntimeExceptions[0]
	if exception.Runtime != "goja.json" || exception.Opcode != 103 || exception.Mode != "normal" || !reflect.DeepEqual(exception.ChangedFields, []string{"error", "events", "output_details", "outputs"}) {
		t.Fatalf("incorrect compiled-call runtime disagreement: %+v", exception)
	}
	if exception.BaselineFields["error"] != "" || exception.ObservedFields["error"] != "error:TypeError" {
		t.Fatal("fixture must retain both sides of goja's TypeError disagreement")
	}
	if len(fixture.Handlers) != 19 {
		t.Fatalf("incomplete call fixture: %d handler slots", len(fixture.Handlers))
	}
	count := 0
	for _, h := range fixture.Handlers {
		plan, ok := CompileLiveCalls(h.Source)
		if !ok {
			t.Fatalf("missing original call source %d", h.Opcode)
		}
		for _, want := range h.Cases {
			count++
			mode := want["mode"].(string)
			t.Run(fmt.Sprintf("%03d/%s", h.Opcode, mode), func(t *testing.T) {
				got := executeCallFixture(h.Opcode, mode, plan)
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
	t.Logf("matched %d retained original cases across %d handler slots; Node/non-strict QJS agree, goja differs on 103/normal", count, len(fixture.Handlers))
}

func TestLiveSecureStorageLiteralProperty(t *testing.T) {
	const source = `function(n,e,a,v,i,o){var v="secureStorage.get",i=e(n);a(n,i[v])}`
	plan, ok := CompileLiveCalls(source)
	if !ok {
		t.Fatal("secureStorage.get handler has no source-bound plan")
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	object, err := NewLiveOrdinaryObject(LivePrimitive(Null()), r.Coercion)
	if err != nil {
		t.Fatal(err)
	}
	want := LivePrimitive(String("answer"))
	if err = object.Set(LivePrimitive(String("secureStorage.get")), want); err != nil {
		t.Fatal(err)
	}
	read := false
	var got LiveValue
	h := r.HandlerIO()
	h.Read = func(kind string) (LiveValue, error) {
		if read || kind != "value" {
			t.Fatalf("unexpected read %q after %t", kind, read)
		}
		read = true
		return LiveValue{Object: object}, nil
	}
	h.Store = func(value LiveValue) error { got = value; return nil }
	if err = plan.Execute(h, &LiveControlState{}, [4]LiveValue{}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("literal property result = %v, want %v", got, want)
	}
}

func TestLiveCmdLiteralProperty(t *testing.T) {
	const source = `function(n,e,a,v,i,o){var v="cmd.exe /c",i=e(n);a(n,i[v])}`
	plan, ok := CompileLiveCalls(source)
	if !ok {
		t.Fatal("cmd.exe /c handler has no source-bound plan")
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	object, err := NewLiveOrdinaryObject(LivePrimitive(Null()), r.Coercion)
	if err != nil {
		t.Fatal(err)
	}
	want := LivePrimitive(String("answer"))
	if err = object.Set(LivePrimitive(String("cmd.exe /c")), want); err != nil {
		t.Fatal(err)
	}
	var got LiveValue
	h := r.HandlerIO()
	h.Read = func(kind string) (LiveValue, error) { return LiveValue{Object: object}, nil }
	h.Store = func(value LiveValue) error { got = value; return nil }
	if err = plan.Execute(h, &LiveControlState{}, [4]LiveValue{}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("literal property result = %v, want %v", got, want)
	}
}
