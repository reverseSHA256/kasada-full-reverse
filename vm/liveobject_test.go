package vm

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"strconv"
	"testing"
)

func ordinaryWire(value LiveValue) string {
	if value.Symbol != nil {
		return "symbol:" + value.Symbol.Description()
	}
	if value.Object != nil {
		return "object"
	}
	if value.Primitive.Kind == KindNumber {
		return "number:" + toString(value.Primitive)
	}
	return callWire(value)
}

func executeOrdinaryObjectFixture(t *testing.T, op int, mode string, plan LiveHandlerPlan, withSetup ...bool) map[string]any {
	t.Helper()
	events, outputs := []string{}, []string{}
	setup := []any{}
	c := LiveCoercion{TypeError: func(string) error {
		return &LiveThrown{Value: LiveValue{Object: &callTestObject{errorName: "TypeError"}}}
	}}
	object := func(prototype LiveValue) *LiveOrdinaryObject {
		o, err := NewLiveOrdinaryObject(prototype, c)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	parent := object(LivePrimitive(Null()))
	subject := object(LiveValue{Object: parent})
	key := LivePrimitive(String("x"))
	define := func(target *LiveOrdinaryObject, key LiveValue, d LiveProperty) {
		ok, err := target.DefineOwnProperty(key, d)
		if err != nil || !ok {
			t.Fatalf("fixture property definition: %v/%v", ok, err)
		}
	}
	data := func(target *LiveOrdinaryObject, key, value LiveValue, writable, configurable bool) {
		define(target, key, LiveProperty{Value: value, Writable: writable, Enumerable: true, Configurable: configurable})
	}
	getter := LiveValue{Object: &coercionTestFunction{call: func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
		events = append(events, "getter:"+strconv.FormatBool(receiver.Object == subject))
		if mode == "getter-throw" {
			return LiveValue{}, callSentinel()
		}
		return LivePrimitive(Number(5)), nil
	}}}
	setter := LiveValue{Object: &coercionTestFunction{call: func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
		events = append(events, "setter:"+strconv.FormatBool(receiver.Object == subject)+":"+ordinaryWire(args[0]))
		if mode == "setter-throw" {
			return LiveValue{}, callSentinel()
		}
		return LivePrimitive(Undefined()), receiver.Object.Set(LivePrimitive(String("y")), args[0])
	}}}
	switch mode {
	case "redefine-locked-value", "redefine-locked-same", "redefine-locked-writable", "redefine-locked-enumerable", "redefine-locked-accessor", "redefine-nan", "redefine-negative-zero":
		value := LivePrimitive(Number(7))
		if mode == "redefine-nan" {
			value = LivePrimitive(Number(math.NaN()))
		}
		if mode == "redefine-negative-zero" {
			value = LivePrimitive(Number(math.Copysign(0, -1)))
		}
		data(subject, key, value, false, false)
		d, _, _ := subject.OwnProperty(key)
		switch mode {
		case "redefine-locked-value":
			d.Value = LivePrimitive(Number(9))
		case "redefine-locked-writable":
			d.Writable = true
		case "redefine-locked-enumerable":
			d.Enumerable = false
		case "redefine-locked-accessor":
			d.Accessor = true
			d.Getter = getter
		case "redefine-negative-zero":
			d.Value = LivePrimitive(Number(0))
		}
		ok, err := subject.DefineOwnProperty(key, d)
		if err != nil {
			t.Fatal(err)
		}
		setup = append(setup, ok)
	case "define-nonextensible":
		subject.PreventExtensions()
		ok, err := subject.DefineOwnProperty(key, LiveProperty{Value: LivePrimitive(Number(7)), Writable: true, Enumerable: true, Configurable: true})
		if err != nil {
			t.Fatal(err)
		}
		setup = append(setup, ok)
	case "delete-recreate-order":
		data(subject, key, LivePrimitive(Number(7)), true, true)
		data(subject, LivePrimitive(String("y")), LivePrimitive(Number(9)), true, true)
		ok, err := subject.Delete(key)
		if err != nil {
			t.Fatal(err)
		}
		setup = append(setup, ok)
		data(subject, key, LivePrimitive(Number(11)), true, true)
	case "ordered-keys":
		for _, k := range []string{"b", "10", "2", "a", "01"} {
			data(subject, LivePrimitive(String(k)), LivePrimitive(Number(7)), true, true)
		}
		data(subject, LiveValue{Symbol: NewLiveSymbol("key")}, LivePrimitive(Number(9)), true, true)
	case "change-prototype":
		alternate := object(LivePrimitive(Null()))
		data(alternate, key, LivePrimitive(Number(13)), true, true)
		ok, err := subject.SetPrototypeOf(LiveValue{Object: alternate})
		if err != nil {
			t.Fatal(err)
		}
		setup = append(setup, ok)
	case "prototype-cycle":
		data(subject, key, LivePrimitive(Number(7)), true, true)
		ok, err := parent.SetPrototypeOf(LiveValue{Object: subject})
		if err != nil {
			t.Fatal(err)
		}
		setup = append(setup, ok)
	case "prevent-prototype-change", "same-prototype-nonextensible":
		data(subject, key, LivePrimitive(Number(7)), true, true)
		subject.PreventExtensions()
		proto := LivePrimitive(Null())
		if mode == "same-prototype-nonextensible" {
			proto = LiveValue{Object: parent}
		}
		ok, err := subject.SetPrototypeOf(proto)
		if err != nil {
			t.Fatal(err)
		}
		setup = append(setup, ok)
	case "inherited-data":
		data(parent, key, LivePrimitive(Number(7)), true, true)
	case "inherited-readonly":
		data(parent, key, LivePrimitive(Number(7)), false, true)
	case "inherited-setter", "setter-throw":
		define(parent, key, LiveProperty{Accessor: true, Getter: getter, Setter: setter, Enumerable: true, Configurable: true})
	case "inherited-getter", "getter-throw":
		define(parent, key, LiveProperty{Accessor: true, Getter: getter, Enumerable: true, Configurable: true})
	case "own-accessor":
		define(subject, key, LiveProperty{Accessor: true, Getter: getter, Setter: setter, Enumerable: true, Configurable: true})
	case "nonextensible":
		subject.PreventExtensions()
	case "own-readonly":
		data(subject, key, LivePrimitive(Number(7)), false, true)
	case "own-locked":
		data(subject, key, LivePrimitive(Number(7)), true, false)
	case "inherited-undefined":
		data(parent, key, LivePrimitive(Undefined()), true, true)
	case "null-prototype":
		subject = object(LivePrimitive(Null()))
		data(subject, key, LivePrimitive(Number(7)), true, true)
	case "symbol-key":
		key = LiveValue{Symbol: NewLiveSymbol("key")}
		data(subject, key, LivePrimitive(Number(7)), true, true)
	case "object-key", "key-throws":
		data(subject, key, LivePrimitive(Number(7)), true, true)
		keyObject := object(LivePrimitive(Null()))
		method := LiveValue{Object: &coercionTestFunction{call: func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			events = append(events, "key:"+args[0].Primitive.Str)
			if mode == "key-throws" {
				return LiveValue{}, callSentinel()
			}
			return LivePrimitive(String("x")), nil
		}}}
		data(keyObject, LiveToPrimitiveKey(), method, true, true)
		key = LiveValue{Object: keyObject}
	default:
		data(subject, key, LivePrimitive(Number(7)), true, true)
	}
	args := []LiveValue{{Object: subject}, key}
	if op == 121 {
		args = append(args, LivePrimitive(Number(23)))
	}
	if op == 27 || op == 155 {
		args = []LiveValue{key, {Object: subject}}
	}
	position := 0
	h := LiveHandlerIO{Read: func(kind string) (LiveValue, error) {
		events = append(events, "read:"+kind)
		if position >= len(args) {
			return LiveValue{}, fmt.Errorf("fixture underflow")
		}
		value := args[position]
		position++
		return value, nil
	}, Store: func(value LiveValue) error {
		w := ordinaryWire(value)
		events = append(events, "store:"+w)
		outputs = append(outputs, w)
		return nil
	}}
	_, err := plan.Execute(h, nil, [4]LiveValue{})
	errorText := ""
	if err != nil {
		if thrown, ok := err.(*LiveThrown); ok {
			errorText = callWire(thrown.Value)
		} else {
			errorText = "Go error: " + err.Error()
		}
	}
	snapshot := func(object *LiveOrdinaryObject) []any {
		out := []any{}
		keys, err := object.OrdinaryOwnKeys()
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range keys {
			d, exists, err := object.OwnProperty(key)
			if err != nil || !exists {
				t.Fatal("missing own descriptor")
			}
			r := map[string]any{"key": ordinaryWire(key), "enumerable": d.Enumerable, "configurable": d.Configurable}
			if d.Accessor {
				r["getter"] = liveIsCallable(d.Getter)
				r["setter"] = liveIsCallable(d.Setter)
			} else {
				r["value"] = ordinaryWire(d.Value)
				r["writable"] = d.Writable
			}
			out = append(out, r)
		}
		return out
	}
	prototype, _ := subject.GetPrototypeOf()
	result := map[string]any{"opcode": op, "mode": mode, "events": events, "outputs": outputs, "error": errorText, "returned": "undefined", "consumed": position, "own": snapshot(subject), "parent": snapshot(parent), "extensible": subject.IsExtensible(), "null_prototype": prototype.Object == nil && prototype.Primitive.Kind == KindNull}
	if len(withSetup) > 0 && withSetup[0] {
		result["setup"] = setup
	}
	return result
}

func TestLiveOrdinaryObjectsMatchOriginalHandlers(t *testing.T) {
	testLiveObjectFixture(t, "testdata/liveobjects-original.json", 5, 78, false)
}
func TestLiveOrdinaryObjectInvariantsMatchOriginal(t *testing.T) {
	testLiveObjectFixture(t, "testdata/liveobject-invariants-original.json", 1, 14, true)
}
func testLiveObjectFixture(t *testing.T, path string, slots, cases int, withSetup bool) {
	t.Helper()
	b, err := os.ReadFile(path)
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
	if len(fixture.Handlers) != slots {
		t.Fatalf("expected %d source-bound object handler fixtures", slots)
	}
	count := 0
	for _, handler := range fixture.Handlers {
		plan, ok := CompileLiveHandler(handler.Source)
		if !ok {
			t.Fatal("uncompiled source-bound object handler")
		}
		for _, want := range handler.Cases {
			count++
			mode := want["mode"].(string)
			t.Run(strconv.Itoa(handler.Opcode)+"/"+mode, func(t *testing.T) {
				got := executeOrdinaryObjectFixture(t, handler.Opcode, mode, plan, withSetup)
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
	if count != cases {
		t.Fatalf("expected %d original ordinary object cases, got %d", cases, count)
	}
}
