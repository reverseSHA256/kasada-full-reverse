package vm

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
)

// This boundary implements only the descriptor Proxy's labelled Has/Get traps.
// All descriptor storage, inherited reads and target definitions use production
// ordinary objects. It is not a general Proxy implementation.
type descriptorFixtureBoundary struct {
	*LiveOrdinaryObject
	events *[]string
	mode   string
}

func (o *descriptorFixtureBoundary) Has(key LiveValue) (bool, error) {
	*o.events = append(*o.events, "has:"+key.Primitive.Str)
	if o.mode == "has-throws" {
		return false, callSentinel()
	}
	return o.LiveOrdinaryObject.Has(key)
}
func (o *descriptorFixtureBoundary) Get(key LiveValue) (LiveValue, error) {
	*o.events = append(*o.events, "get:"+key.Primitive.Str)
	return o.LiveOrdinaryObject.GetWithReceiver(key, LiveValue{Object: o})
}

func executeDescriptorFixture(t *testing.T, op int, mode string, plan LiveHandlerPlan) map[string]any {
	t.Helper()
	events, outputs := []string{}, []string{}
	c := LiveCoercion{TypeError: func(string) error {
		return &LiveThrown{Value: LiveValue{Object: &callTestObject{errorName: "TypeError"}}}
	}}
	object := func(proto LiveValue) *LiveOrdinaryObject {
		o, err := NewLiveOrdinaryObject(proto, c)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	target := object(LivePrimitive(Null()))
	define := func(o *LiveOrdinaryObject, name string, d LiveProperty) {
		ok, err := o.DefineOwnProperty(LivePrimitive(String(name)), d)
		if err != nil || !ok {
			t.Fatalf("descriptor fixture definition failed: %v/%v", ok, err)
		}
	}
	data := func(o *LiveOrdinaryObject, name string, value LiveValue) {
		define(o, name, LiveProperty{Value: value, Writable: true, Enumerable: true, Configurable: true})
	}
	data(target, "x", LivePrimitive(Number(7)))
	getter := LiveValue{Object: &coercionTestFunction{call: func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
		events = append(events, fmt.Sprintf("target-get:%v", receiver.Object == target))
		return LivePrimitive(Number(31)), nil
	}}}
	setter := LiveValue{Object: &coercionTestFunction{call: func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
		events = append(events, fmt.Sprintf("target-set:%v:%s", receiver.Object == target, toString(args[0].Primitive)))
		return LivePrimitive(Undefined()), nil
	}}}
	descriptor := object(LivePrimitive(Null()))
	for name, value := range map[string]LiveValue{"value": LivePrimitive(Number(23)), "writable": LivePrimitive(Bool(true)), "enumerable": LivePrimitive(Bool(false)), "configurable": LivePrimitive(Bool(false))} {
		data(descriptor, name, value)
	}
	var attributes LiveValue
	switch mode {
	case "generic":
		descriptor = object(LivePrimitive(Null()))
		data(descriptor, "enumerable", LivePrimitive(Bool(false)))
	case "data-to-accessor":
		descriptor = object(LivePrimitive(Null()))
		data(descriptor, "get", getter)
	case "accessor-to-data", "generic-accessor":
		define(target, "x", LiveProperty{Accessor: true, Getter: getter, Setter: setter, Enumerable: true, Configurable: true})
		descriptor = object(LivePrimitive(Null()))
		if mode == "accessor-to-data" {
			data(descriptor, "value", LivePrimitive(Number(23)))
		} else {
			data(descriptor, "enumerable", LivePrimitive(Bool(false)))
		}
	case "mixed":
		descriptor = object(LivePrimitive(Null()))
		data(descriptor, "value", LivePrimitive(Number(23)))
		data(descriptor, "get", getter)
	case "invalid-getter":
		descriptor = object(LivePrimitive(Null()))
		data(descriptor, "get", LivePrimitive(Number(1)))
	case "invalid-setter":
		descriptor = object(LivePrimitive(Null()))
		data(descriptor, "set", LivePrimitive(Null()))
	case "undefined-getter":
		descriptor = object(LivePrimitive(Null()))
		data(descriptor, "get", LivePrimitive(Undefined()))
	case "inherited":
		parent := object(LivePrimitive(Null()))
		data(parent, "value", LivePrimitive(Number(23)))
		data(parent, "writable", LivePrimitive(Bool(true)))
		descriptor = object(LiveValue{Object: parent})
	case "value-getter", "value-throws":
		descriptor = object(LivePrimitive(Null()))
		fn := LiveValue{Object: &coercionTestFunction{call: func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
			events = append(events, fmt.Sprintf("descriptor-value:%v", receiver.Object == attributes.Object))
			if mode == "value-throws" {
				return LiveValue{}, callSentinel()
			}
			return LivePrimitive(Number(23)), nil
		}}}
		define(descriptor, "value", LiveProperty{Accessor: true, Getter: fn})
	case "boolean-object":
		descriptor = object(LivePrimitive(Null()))
		data(descriptor, "enumerable", LiveValue{Object: object(LivePrimitive(Null()))})
	case "readonly-failure":
		define(target, "x", LiveProperty{Value: LivePrimitive(Number(7)), Enumerable: true})
		descriptor = object(LivePrimitive(Null()))
		data(descriptor, "value", LivePrimitive(Number(23)))
	case "extra-ignored":
		fn := LiveValue{Object: &coercionTestFunction{call: func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, "unexpected-other")
			return LiveValue{}, callSentinel()
		}}}
		define(descriptor, "other", LiveProperty{Accessor: true, Getter: fn})
	}
	attributes = LiveValue{Object: &descriptorFixtureBoundary{LiveOrdinaryObject: descriptor, events: &events, mode: mode}}
	if mode == "attributes-primitive" {
		attributes = LivePrimitive(Number(1))
	}
	if mode == "attributes-undefined" {
		attributes = LivePrimitive(Undefined())
	}
	key := LivePrimitive(String("x"))
	if mode == "key-object" || mode == "key-throws" || mode == "target-primitive" {
		keyObject := object(LivePrimitive(Null()))
		fn := LiveValue{Object: &coercionTestFunction{call: func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			events = append(events, "key:"+args[0].Primitive.Str)
			if mode == "key-throws" {
				return LiveValue{}, callSentinel()
			}
			return LivePrimitive(String("x")), nil
		}}}
		ok, err := keyObject.DefineOwnProperty(LiveToPrimitiveKey(), LiveProperty{Value: fn, Writable: true, Enumerable: true, Configurable: true})
		if err != nil || !ok {
			t.Fatal("key fixture definition")
		}
		key = LiveValue{Object: keyObject}
	}
	targetValue := LiveValue{Object: target}
	if mode == "target-primitive" {
		targetValue = LivePrimitive(Number(7))
	}
	_, err := LiveObjectDefineProperty(targetValue, key, attributes, c)
	position := 0
	if err == nil {
		h := LiveHandlerIO{Read: func(string) (LiveValue, error) {
			events = append(events, "read:value")
			position++
			if position == 1 {
				return LiveValue{Object: target}, nil
			}
			return LivePrimitive(String("x")), nil
		}, Store: func(value LiveValue) error {
			w := ordinaryWire(value)
			events = append(events, "store:"+w)
			outputs = append(outputs, w)
			return nil
		}}
		_, err = plan.Execute(h, nil, [4]LiveValue{})
	}
	errorText := ""
	if err != nil {
		if thrown, ok := err.(*LiveThrown); ok {
			errorText = callWire(thrown.Value)
		} else {
			errorText = "Go error: " + err.Error()
		}
	}
	d, _, ownErr := target.OwnProperty(LivePrimitive(String("x")))
	if ownErr != nil {
		t.Fatal(ownErr)
	}
	property := map[string]any{"enumerable": d.Enumerable, "configurable": d.Configurable}
	if d.Accessor {
		property["getter"] = liveIsCallable(d.Getter)
		property["setter"] = liveIsCallable(d.Setter)
	} else {
		property["value"] = ordinaryWire(d.Value)
		property["writable"] = d.Writable
	}
	return map[string]any{"opcode": op, "mode": mode, "events": events, "outputs": outputs, "error": errorText, "returned": "undefined", "consumed": position, "property": property}
}

func TestLivePropertyDescriptorsMatchOriginalNodeProfile(t *testing.T) {
	b, err := os.ReadFile("testdata/livedescriptors-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		ExpectedResultsRuntime string                      `json:"expected_results_runtime"`
		RuntimeProfiles        map[string][]map[string]any `json:"runtime_profiles"`
		Handlers               []struct {
			Opcode int
			Source string
			Cases  []map[string]any
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.ExpectedResultsRuntime != "node.json" || len(fixture.Handlers) != 1 || len(fixture.Handlers[0].Cases) != 21 || len(fixture.RuntimeProfiles) != 3 {
		t.Fatal("incomplete explicit descriptor runtime profiles")
	}
	for _, name := range []string{"node.json", "goja.json", "frida.json"} {
		if len(fixture.RuntimeProfiles[name]) != 21 {
			t.Fatal("missing original runtime profile")
		}
	}
	handler := fixture.Handlers[0]
	plan, ok := CompileLiveHandler(handler.Source)
	if !ok {
		t.Fatal("missing source-bound property handler")
	}
	for _, want := range handler.Cases {
		mode := want["mode"].(string)
		t.Run(mode, func(t *testing.T) {
			got := executeDescriptorFixture(t, handler.Opcode, mode, plan)
			b, _ := json.Marshal(got)
			var normalized map[string]any
			_ = json.Unmarshal(b, &normalized)
			if !reflect.DeepEqual(normalized, want) {
				wb, _ := json.Marshal(want)
				t.Fatalf("Go: %s\nOriginal Node: %s", b, wb)
			}
		})
	}
}
