package vm

import (
	"encoding/json"
	"math"
	"os"
	"reflect"
	"testing"
)

func executeDispatchFixture(t *testing.T, mode string, encoded []string, initialKey float64, delayed int) map[string]any {
	t.Helper()
	events := []string{}
	exception := func(name string) error {
		return &LiveThrown{Value: LiveValue{Object: &callTestObject{errorName: name}}}
	}
	c := LiveCoercion{TypeError: func(string) error { return exception("TypeError") }, SyntaxError: func(string) error { return exception("SyntaxError") }}
	object := func() *LiveOrdinaryObject {
		o, err := NewLiveOrdinaryObject(LivePrimitive(Null()), c)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	context := LiveFunctionContext{Global: LiveValue{Object: object()}, ObjectPrototype: LiveValue{Object: object()}, FunctionPrototype: LiveValue{Object: object()}, Coercion: c}
	dispatch, err := newLiveDispatchPool(encoded, LivePrimitive(Number(initialKey)), LiveDispatchRuntime{Functions: context, ArrayPrototype: LivePrimitive(Null())})
	if err != nil {
		t.Fatal(err)
	}
	get := func(key LiveValue) (LiveValue, error) { return dispatch.Get(key) }
	number := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	if mode == "prefix-replaced" {
		if err = dispatch.Set(number(189), str(encoded[0])); err != nil {
			t.Fatal(err)
		}
	}
	var mapping LiveValue
	mapping, err = get(number(math.Inf(1)))
	if err != nil {
		t.Fatal(err)
	}
	setKey := func(value LiveValue) error {
		function, err := get(number(math.NaN()))
		if err != nil {
			return err
		}
		_, err = liveInvoke(function, LiveValue{Object: dispatch}, []LiveValue{value})
		return err
	}
	setSlot := func(value LiveValue) error { return mapping.Object.Set(str("0"), value) }
	same := func(a, b LiveValue) bool {
		equal, err := liveStrictEqual(a, b)
		if err != nil {
			t.Fatal(err)
		}
		return equal
	}
	sourceOf := func(value LiveValue) string {
		function, ok := value.Object.(interface{ FunctionSource() string })
		if !ok {
			t.Fatal("reference expects a function source")
		}
		return function.FunctionSource()
	}
	describe := func(value LiveValue) map[string]any {
		if same(value, mapping) {
			length, err := value.Object.Get(str("length"))
			if err != nil {
				t.Fatal(err)
			}
			return map[string]any{"kind": "mapping", "length": length.Primitive.Num}
		}
		if liveIsCallable(value) {
			return map[string]any{"kind": "function", "source": sourceOf(value)}
		}
		return map[string]any{"kind": liveValueType(value)}
	}
	coercible := func(label string, text *string) LiveValue {
		o := object()
		function := LiveValue{Object: &coercionTestFunction{call: func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			events = append(events, label+":"+args[0].Primitive.Str)
			return str(*text), nil
		}}}
		ok, err := o.DefineOwnProperty(LiveToPrimitiveKey(), LiveProperty{Value: function, Writable: true, Configurable: true})
		if err != nil || !ok {
			t.Fatal("dispatch key object fixture")
		}
		return LiveValue{Object: o}
	}
	var result any
	if mode != "uninitialized" {
		err = setKey(number(147))
	}
	key := number(0)
	if err == nil {
		switch mode {
		case "numeric-1":
			key = number(1)
		case "string-empty":
			key = str("")
		case "numeric-string":
			key = str("1")
		case "hex-string":
			key = str("0x1")
		case "fraction":
			key = number(1.5)
		case "out-of-range":
			key = number(189)
		case "negative":
			key = number(-1)
		case "infinity":
			key = number(math.Inf(1))
		case "negative-infinity":
			key = number(math.Inf(-1))
		case "undefined":
			key = LivePrimitive(Undefined())
		case "foo":
			key = str("foo")
		case "null":
			key = LivePrimitive(Null())
		case "true":
			key = LivePrimitive(Bool(true))
		case "nan":
			key = number(math.NaN())
		case "symbol":
			key = LiveValue{Symbol: NewLiveSymbol("key")}
		case "object-key":
			text := "1"
			key = coercible("key", &text)
		case "uninitialized":
			key = number(float64(delayed))
		case "delayed-zero":
			err = setKey(number(0))
			key = number(float64(delayed))
		case "delayed-string":
			err = setKey(str("147"))
			key = number(float64(delayed))
		case "swap":
			var a, b, x, y LiveValue
			a, err = get(number(0))
			if err == nil {
				b, err = get(number(1))
			}
			if err == nil {
				err = setSlot(number(1))
			}
			if err == nil {
				err = mapping.Object.Set(str("1"), number(0))
			}
			if err == nil {
				x, err = get(number(0))
			}
			if err == nil {
				y, err = get(number(1))
			}
			if err == nil {
				result = map[string]any{"first_same": same(x, b), "second_same": same(y, a), "value": describe(x)}
			}
		case "alias-number", "alias-string":
			var a, b, again LiveValue
			a, err = get(number(1))
			if err == nil {
				slot := number(1)
				if mode == "alias-string" {
					slot = str("1")
				}
				err = setSlot(slot)
			}
			if err == nil {
				b, err = get(number(0))
			}
			if err == nil {
				again, err = get(number(0))
			}
			if err == nil {
				result = map[string]any{"same": same(a, b), "cached": same(b, again), "source_same": sourceOf(a) == sourceOf(b), "value": describe(b)}
			}
		case "object-slot":
			text := "1"
			err = setSlot(coercible("slot", &text))
			var a, again LiveValue
			if err == nil {
				a, err = get(number(0))
			}
			text = "2"
			if err == nil {
				again, err = get(number(0))
			}
			if err == nil {
				result = map[string]any{"same": same(a, again), "value": describe(a)}
			}
		case "object-slot-two":
			text := "1"
			var a, b LiveValue
			err = setSlot(coercible("slot", &text))
			if err == nil {
				a, err = get(number(0))
			}
			if err == nil {
				err = setSlot(coercible("slot", &text))
			}
			if err == nil {
				b, err = get(number(0))
			}
			if err == nil {
				result = map[string]any{"same": same(a, b), "source_same": sourceOf(a) == sourceOf(b), "value": describe(b)}
			}
		case "cache-key-change":
			var a, b LiveValue
			a, err = get(number(0))
			if err == nil {
				err = setKey(number(0))
			}
			if err == nil {
				b, err = get(number(0))
			}
			if err == nil {
				result = map[string]any{"same": same(a, b), "value": describe(b)}
			}
		case "encoded-before":
			err = dispatch.Set(number(0), str(encoded[1]))
		case "encoded-after":
			var a, b LiveValue
			a, err = get(number(0))
			if err == nil {
				err = dispatch.Set(number(0), str(encoded[1]))
			}
			if err == nil {
				b, err = get(number(0))
			}
			if err == nil {
				result = map[string]any{"same": same(a, b), "value": describe(b)}
			}
		case "mapping-empty":
			err = mapping.Object.Set(str("length"), number(0))
		}
	}
	if err == nil && result == nil {
		var value LiveValue
		value, err = get(key)
		if err == nil {
			result = describe(value)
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
	return map[string]any{"mode": mode, "events": events, "result": result, "error": errorText}
}

func TestLiveMutableDispatchMatchesOriginalProxy(t *testing.T) {
	b, err := os.ReadFile("testdata/livedispatch-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Encoded    []string
		InitialKey float64 `json:"initial_key"`
		Delayed    int     `json:"delayed_slot"`
		Cases      []map[string]any
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Encoded) != 190 || len(fixture.Cases) != 30 {
		t.Fatal("incomplete original encrypted dispatch fixture")
	}
	for _, want := range fixture.Cases {
		mode := want["mode"].(string)
		t.Run(mode, func(t *testing.T) {
			got := executeDispatchFixture(t, mode, fixture.Encoded, fixture.InitialKey, fixture.Delayed)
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
