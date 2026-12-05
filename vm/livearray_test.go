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

func executeArrayFixture(t *testing.T, op int, mode string, plan LiveHandlerPlan, compatibility bool) map[string]any {
	t.Helper()
	events, outputs, setup := []string{}, []string{}, []any{}
	exception := func(name string) error {
		return &LiveThrown{Value: LiveValue{Object: &callTestObject{errorName: name}}}
	}
	c := LiveCoercion{TypeError: func(string) error { return exception("TypeError") }, RangeError: func(string) error { return exception("RangeError") }}
	subject, err := NewLiveArray(LivePrimitive(Null()), c, 0)
	if err != nil {
		t.Fatal(err)
	}
	subject.CoerceReadOnlyLength = compatibility
	mustSet := func(key string, value LiveValue) {
		if err := subject.Set(LivePrimitive(String(key)), value); err != nil {
			t.Fatal(err)
		}
	}
	mustSet("0", LivePrimitive(Number(7)))
	mustSet("1", LivePrimitive(Number(9)))
	key, value := LivePrimitive(String("2")), LivePrimitive(Number(23))
	lengthKey := LivePrimitive(String("length"))
	freezeLength := func() {
		d, _, _ := subject.OwnProperty(lengthKey)
		d.Writable = false
		ok, err := subject.DefineOwnProperty(lengthKey, d)
		if err != nil || !ok {
			t.Fatalf("freeze length: %v/%v", ok, err)
		}
	}
	lockIndex := func() {
		k := LivePrimitive(String("1"))
		d, _, _ := subject.OwnProperty(k)
		d.Configurable = false
		ok, err := subject.DefineOwnProperty(k, d)
		if err != nil || !ok {
			t.Fatalf("lock array index: %v/%v", ok, err)
		}
	}
	conversions := 0
	switch mode {
	case "sparse":
		key = LivePrimitive(String("5"))
	case "index-max":
		key = LivePrimitive(String("4294967294"))
	case "index-not-array":
		key = LivePrimitive(String("4294967295"))
	case "index-leading-zero":
		key = LivePrimitive(String("01"))
	case "delete-index":
		key = LivePrimitive(String("0"))
	case "delete-length":
		key = lengthKey
	case "delete-locked":
		key = LivePrimitive(String("1"))
		lockIndex()
	case "length-grow":
		key = lengthKey
		value = LivePrimitive(Number(5))
	case "length-shrink":
		key = lengthKey
		value = LivePrimitive(Number(1))
	case "length-locked-index":
		mustSet("2", LivePrimitive(Number(11)))
		lockIndex()
		key = lengthKey
		value = LivePrimitive(Number(0))
	case "shrink-and-freeze":
		mustSet("2", LivePrimitive(Number(11)))
		lockIndex()
		d, _, _ := subject.OwnProperty(lengthKey)
		d.Value = LivePrimitive(Number(0))
		d.Writable = false
		ok, err := subject.DefineOwnProperty(lengthKey, d)
		if err != nil {
			t.Fatal(err)
		}
		setup = append(setup, ok)
		key = lengthKey
	case "length-readonly":
		freezeLength()
	case "index-in-readonly-length":
		freezeLength()
		key = LivePrimitive(String("0"))
	case "length-fraction":
		key = lengthKey
		value = LivePrimitive(Number(1.5))
	case "length-negative":
		key = lengthKey
		value = LivePrimitive(Number(-1))
	case "length-nan":
		key = lengthKey
		value = LivePrimitive(Number(math.NaN()))
	case "length-large":
		key = lengthKey
		value = LivePrimitive(Number(4294967296))
	case "length-negative-zero":
		key = lengthKey
		value = LivePrimitive(Number(math.Copysign(0, -1)))
	case "length-object", "length-object-flips", "length-object-throw", "length-readonly-object", "length-coercion-freezes", "length-coercion-grows":
		key = lengthKey
		if mode == "length-readonly-object" {
			freezeLength()
		}
		object, err := NewLiveOrdinaryObject(LivePrimitive(Null()), c)
		if err != nil {
			t.Fatal(err)
		}
		method := LiveValue{Object: &coercionTestFunction{call: func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			conversions++
			events = append(events, "length:"+args[0].Primitive.Str+":"+strconv.Itoa(conversions))
			if mode == "length-object-throw" {
				return LiveValue{}, callSentinel()
			}
			if mode == "length-coercion-freezes" {
				freezeLength()
			}
			if mode == "length-coercion-grows" {
				mustSet("4", LivePrimitive(Number(33)))
			}
			n := 1
			if mode == "length-object-flips" {
				n = conversions
			}
			return LivePrimitive(Number(float64(n))), nil
		}}}
		ok, err := object.DefineOwnProperty(LiveToPrimitiveKey(), LiveProperty{Value: method, Writable: true, Enumerable: true, Configurable: true})
		if err != nil || !ok {
			t.Fatal("length conversion fixture")
		}
		value = LiveValue{Object: object}
	case "inherited-index-setter":
		prototype, err := NewLiveOrdinaryObject(LivePrimitive(Null()), c)
		if err != nil {
			t.Fatal(err)
		}
		setter := LiveValue{Object: &coercionTestFunction{call: func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
			events = append(events, "setter:"+strconv.FormatBool(receiver.Object == subject)+":"+ordinaryWire(args[0]))
			return LivePrimitive(Undefined()), nil
		}}}
		ok, err := prototype.DefineOwnProperty(key, LiveProperty{Accessor: true, Setter: setter, Configurable: true})
		if err != nil || !ok {
			t.Fatal("array prototype setter fixture")
		}
		ok, err = subject.SetPrototypeOf(LiveValue{Object: prototype})
		if err != nil || !ok {
			t.Fatal("array prototype fixture")
		}
	case "define-length-attributes":
		d, _, _ := subject.OwnProperty(lengthKey)
		d.Configurable = true
		ok, err := subject.DefineOwnProperty(lengthKey, d)
		if err != nil {
			t.Fatal(err)
		}
		setup = append(setup, ok)
		key = lengthKey
	case "array-prototype-cycle":
		parent, err := NewLiveOrdinaryObject(LivePrimitive(Null()), c)
		if err != nil {
			t.Fatal(err)
		}
		ok, err := subject.SetPrototypeOf(LiveValue{Object: parent})
		if err != nil || !ok {
			t.Fatal("array cycle fixture")
		}
		ok, err = parent.SetPrototypeOf(LiveValue{Object: subject})
		if err != nil {
			t.Fatal(err)
		}
		setup = append(setup, ok)
		key = lengthKey
	}
	args := []LiveValue{{Object: subject}, key}
	if op == 121 {
		args = append(args, value)
	}
	position := 0
	h := LiveHandlerIO{Read: func(kind string) (LiveValue, error) {
		events = append(events, "read:"+kind)
		if position >= len(args) {
			return LiveValue{}, fmt.Errorf("array fixture underflow")
		}
		v := args[position]
		position++
		return v, nil
	}, Store: func(value LiveValue) error {
		w := ordinaryWire(value)
		events = append(events, "store:"+w)
		outputs = append(outputs, w)
		return nil
	}}
	_, err = plan.Execute(h, nil, [4]LiveValue{})
	errorText := ""
	if err != nil {
		if thrown, ok := err.(*LiveThrown); ok {
			errorText = callWire(thrown.Value)
		} else {
			errorText = "Go error: " + err.Error()
		}
	}
	own := []any{}
	keys, err := subject.OrdinaryOwnKeys()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		d, exists, err := subject.OwnProperty(k)
		if err != nil || !exists {
			t.Fatal("missing array own descriptor")
		}
		p := map[string]any{"key": ordinaryWire(k), "enumerable": d.Enumerable, "configurable": d.Configurable}
		if d.Accessor {
			p["getter"] = liveIsCallable(d.Getter)
			p["setter"] = liveIsCallable(d.Setter)
		} else {
			p["value"] = ordinaryWire(d.Value)
			p["writable"] = d.Writable
		}
		own = append(own, p)
	}
	return map[string]any{"opcode": op, "mode": mode, "events": events, "outputs": outputs, "error": errorText, "returned": "undefined", "consumed": position, "setup": setup, "own": own}
}

func TestLiveArraysMatchOriginalRuntimeProfiles(t *testing.T) {
	b, err := os.ReadFile("testdata/livearrays-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Handlers []struct {
			Opcode int
			Source string
			Cases  []map[string]any
		}
		RuntimeExceptions []struct {
			Runtime, Mode  string
			Opcode         int
			ObservedEvents []any `json:"observed_events"`
		} `json:"runtime_exceptions"`
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Handlers) != 3 || len(fixture.RuntimeExceptions) != 2 {
		t.Fatal("incomplete array observations/runtime profiles")
	}
	count := 0
	for _, handler := range fixture.Handlers {
		plan, ok := CompileLiveHandler(handler.Source)
		if !ok {
			t.Fatal("missing original array handler")
		}
		for _, want := range handler.Cases {
			count++
			mode := want["mode"].(string)
			for _, compat := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/%s/compat=%v", handler.Opcode, mode, compat), func(t *testing.T) {
					got := executeArrayFixture(t, handler.Opcode, mode, plan, compat)
					b, _ := json.Marshal(got)
					var normalized map[string]any
					_ = json.Unmarshal(b, &normalized)
					expected := map[string]any{}
					for key, value := range want {
						expected[key] = value
					}
					if compat && mode == "length-readonly-object" {
						for _, exception := range fixture.RuntimeExceptions {
							if exception.Opcode != 121 || exception.Mode != mode {
								t.Fatal("unexpected array runtime disagreement")
							}
							if exception.Runtime != "goja.json" && exception.Runtime != "frida.json" {
								t.Fatal("unexpected array runtime")
							}
							expected["events"] = exception.ObservedEvents
						}
					}
					if !reflect.DeepEqual(normalized, expected) {
						wb, _ := json.Marshal(expected)
						t.Fatalf("Go: %s\nOriginal: %s", b, wb)
					}
				})
			}
		}
	}
	if count != 28 {
		t.Fatalf("expected 28 original array cases, got %d", count)
	}
}
