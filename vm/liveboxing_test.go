package vm

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"testing"
)

func executeBoxingFixture(t *testing.T, op int, mode string, plan LiveHandlerPlan) map[string]any {
	t.Helper()
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	number := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	boolean := func(b bool) LiveValue { return LivePrimitive(Bool(b)) }
	object := func() *LiveOrdinaryObject {
		o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	function := func(name string, body func(LiveValue, []LiveValue) (LiveValue, error)) LiveValue {
		f, err := r.NativeFunction(name, 0, false, body)
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: f}
	}
	set := func(o LiveObject, key string, value LiveValue) {
		if err := o.Set(str(key), value); err != nil {
			t.Fatal(err)
		}
	}
	method := func(o LiveObject, key string) LiveValue {
		value, err := o.Get(str(key))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	box := func(value LiveValue) LiveValue {
		v, err := r.ToObject(value)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	events := []string{}
	outputs := []any{}
	consumed := 0
	wire := func(v LiveValue) map[string]any {
		if v.Symbol != nil {
			return map[string]any{"kind": "symbol"}
		}
		if v.Object != nil {
			return map[string]any{"kind": liveValueType(v)}
		}
		switch v.Primitive.Kind {
		case KindNumber:
			if math.IsNaN(v.Primitive.Num) {
				return map[string]any{"kind": "number", "special": "nan"}
			}
			return map[string]any{"kind": "number", "bits": fmt.Sprintf("%016x", math.Float64bits(v.Primitive.Num))}
		case KindString:
			return map[string]any{"kind": "string", "units": UTF16Units(v.Primitive.Str)}
		case KindBoolean:
			return map[string]any{"kind": "boolean", "boolean": v.Primitive.Bool}
		case KindNull:
			return map[string]any{"kind": "null"}
		default:
			return map[string]any{"kind": "undefined"}
		}
	}
	key := func() LiveValue {
		o := object()
		if err := o.Set(LiveToPrimitiveKey(), function("[Symbol.toPrimitive]", func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			events = append(events, "key:"+args[0].Primitive.Str)
			return str("field"), nil
		})); err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: o}
	}
	accessor := func(proto LiveObject, get, setter func(LiveValue, []LiveValue) (LiveValue, error)) {
		p := LiveProperty{Accessor: true, Configurable: true}
		if get != nil {
			p.Getter = function("get field", get)
		}
		if setter != nil {
			p.Setter = function("set field", setter)
		}
		ok, err := proto.(LiveOwnPropertyObject).DefineOwnProperty(str("field"), p)
		if err != nil || !ok {
			t.Fatal("boxing accessor fixture", err)
		}
	}
	input := []LiveValue{}
	afterBase, afterKey := LivePrimitive(Undefined()), str("field")
	if op == 167 {
		receiver := LiveValue{Object: object()}
		target := LivePrimitive(Undefined())
		args := []LiveValue{}
		switch mode {
		case "boolean-empty", "boolean-zero", "boolean-object":
			target = LiveValue{Object: r.Boolean}
			if mode == "boolean-zero" {
				args = []LiveValue{number(math.Copysign(0, -1))}
			} else if mode == "boolean-object" {
				o := object()
				set(o, "valueOf", function("valueOf", func(LiveValue, []LiveValue) (LiveValue, error) {
					events = append(events, "unexpected-conversion")
					return LiveValue{}, &LiveThrown{Value: number(53)}
				}))
				args = []LiveValue{{Object: o}}
			}
		case "number-empty", "number-minus-zero", "number-text", "number-bad", "number-symbol", "number-object":
			target = LiveValue{Object: r.Number}
			switch mode {
			case "number-minus-zero":
				args = []LiveValue{number(math.Copysign(0, -1))}
			case "number-text":
				args = []LiveValue{str("0x2a")}
			case "number-bad":
				args = []LiveValue{str("bad")}
			case "number-symbol":
				args = []LiveValue{{Symbol: NewLiveSymbol("tag")}}
			case "number-object":
				o := object()
				set(o, "valueOf", function("valueOf", func(LiveValue, []LiveValue) (LiveValue, error) {
					events = append(events, "valueOf")
					return str("7"), nil
				}))
				args = []LiveValue{{Object: o}}
			}
		case "string-empty", "string-number", "string-symbol", "string-object":
			target = LiveValue{Object: r.String}
			switch mode {
			case "string-number":
				args = []LiveValue{number(1e21)}
			case "string-symbol":
				args = []LiveValue{{Symbol: NewLiveSymbol("tag")}}
			case "string-object":
				o := object()
				set(o, "toString", function("toString", func(LiveValue, []LiveValue) (LiveValue, error) {
					events = append(events, "toString")
					return str("text"), nil
				}))
				args = []LiveValue{{Object: o}}
			}
		case "boxed-boolean":
			target = method(r.BooleanPrototype, "valueOf")
			receiver = box(boolean(false))
		case "boxed-number":
			target = method(r.NumberPrototype, "valueOf")
			receiver = box(number(math.Copysign(0, -1)))
		case "boxed-string":
			target = method(r.StringPrototype, "valueOf")
			receiver = box(str("😀"))
		case "boxed-symbol":
			target = method(r.SymbolPrototype, "valueOf")
			receiver = box(LiveValue{Symbol: NewLiveSymbol("tag")})
		case "prototype-boolean":
			target = method(r.BooleanPrototype, "valueOf")
			receiver = LiveValue{Object: r.BooleanPrototype}
		case "prototype-number":
			target = method(r.NumberPrototype, "valueOf")
			receiver = LiveValue{Object: r.NumberPrototype}
		case "prototype-string":
			target = method(r.StringPrototype, "valueOf")
			receiver = LiveValue{Object: r.StringPrototype}
		case "prototype-symbol":
			target = method(r.SymbolPrototype, "valueOf")
			receiver = LiveValue{Object: r.SymbolPrototype}
		case "valueOf-wrong":
			target = method(r.NumberPrototype, "valueOf")
			receiver = box(boolean(true))
		case "boolean-toString":
			target = method(r.BooleanPrototype, "toString")
			receiver = box(boolean(false))
		case "number-toString", "number-radix-error":
			target = method(r.NumberPrototype, "toString")
			receiver = number(math.Copysign(0, -1))
			if mode == "number-radix-error" {
				receiver = number(7)
				args = []LiveValue{number(1)}
			}
		case "string-toString":
			target = method(r.StringPrototype, "toString")
			receiver = box(str("😀"))
		case "fromCharCode":
			target = method(r.String, "fromCharCode")
			args = []LiveValue{number(0x1d83d), number(0xde00), number(-1), number(65.9)}
		case "hasOwn-primitive", "hasOwn-null-key":
			target = method(r.ObjectPrototype, "hasOwnProperty")
			receiver = str("😀")
			args = []LiveValue{str("1")}
			if mode == "hasOwn-null-key" {
				receiver = LivePrimitive(Null())
				args = []LiveValue{key()}
			}
		default:
			t.Fatal("unknown boxing apply fixture", mode)
		}
		list, err := r.newArray(nil)
		if err != nil {
			t.Fatal(err)
		}
		for i, value := range args {
			set(list.Object, fmt.Sprint(i), value)
		}
		input = []LiveValue{receiver, target, list}
	} else if op == 134 {
		value, property := str("😀"), str("length")
		switch mode {
		case "string-0":
			property = number(0)
		case "string-1":
			property = number(1)
		case "string-outside":
			property = number(2)
		case "number-missing":
			value, property = number(7), str("field")
		case "null-key":
			value, property = LivePrimitive(Null()), key()
		case "undefined-key":
			value, property = LivePrimitive(Undefined()), key()
		case "symbol-description":
			value, property = LiveValue{Symbol: NewLiveSymbol("tag")}, str("description")
		case "number-getter":
			value, property = number(7), str("field")
			accessor(r.NumberPrototype, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
				events = append(events, "get:"+liveValueType(receiver))
				return number(receiver.Primitive.Num + 1), nil
			}, nil)
		case "string-getter":
			property = str("field")
			accessor(r.StringPrototype, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
				events = append(events, "get:"+liveValueType(receiver))
				return receiver, nil
			}, nil)
		case "boolean-getter":
			value, property = boolean(true), str("field")
			accessor(r.BooleanPrototype, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
				events = append(events, "get:"+liveValueType(receiver))
				return receiver, nil
			}, nil)
		}
		input = []LiveValue{value, property}
	} else {
		value, property := number(7), str("field")
		switch mode {
		case "string-index":
			value, property = str("😀"), number(0)
		case "null-key":
			value, property = LivePrimitive(Null()), key()
		case "boolean-setter", "symbol-setter":
			proto := LiveObject(r.BooleanPrototype)
			value = boolean(true)
			if mode == "symbol-setter" {
				proto = r.SymbolPrototype
				value = LiveValue{Symbol: NewLiveSymbol("tag")}
			}
			accessor(proto, nil, func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
				events = append(events, "set:"+liveValueType(receiver)+":"+toString(args[0].Primitive))
				return LivePrimitive(Undefined()), nil
			})
		}
		input = []LiveValue{value, property, number(9)}
		afterBase, afterKey = value, property
	}
	h := r.HandlerIO()
	h.Calls = &LiveCallRuntime{MetadataKey: str("metadata")}
	h.Read = func(string) (LiveValue, error) {
		events = append(events, "read:value")
		if consumed >= len(input) {
			return LiveValue{}, fmt.Errorf("boxing fixture underflow")
		}
		v := input[consumed]
		consumed++
		return v, nil
	}
	h.Store = func(value LiveValue) error {
		events = append(events, "store")
		outputs = append(outputs, wire(value))
		return nil
	}
	state := &LiveControlState{Frame: &LiveControlFrame{PC: number(1), Scope: &LiveScope{}, Result: str("old")}}
	_, runErr := plan.Execute(h, state, [4]LiveValue{})
	returned := LivePrimitive(Undefined())
	if runErr == nil && op == 167 {
		returned = state.Frame.Result
	}
	errorText := ""
	if runErr != nil {
		var thrown *LiveThrown
		if !errors.As(runErr, &thrown) {
			errorText = "go-error:" + runErr.Error()
		} else if _, ok := thrown.Value.Object.(*LiveErrorObject); ok {
			name, err := thrown.Value.Object.Get(str("name"))
			if err != nil {
				t.Fatal(err)
			}
			errorText = "error:" + name.Primitive.Str
		} else {
			errorText = liveValueType(thrown.Value) + ":" + toString(thrown.Value.Primitive)
		}
	}
	response := map[string]any{"opcode": op, "mode": mode, "events": events, "outputs": outputs, "consumed": consumed, "result": wire(returned), "error": errorText}
	if op == 121 && !liveNullish(afterBase) {
		value, err := r.GetProperty(afterBase, afterKey)
		if err != nil {
			t.Fatal(err)
		}
		response["after"] = wire(value)
	}
	return response
}

func TestLiveBoxingMatchesOriginalHandlers(t *testing.T) {
	b, err := os.ReadFile("testdata/liveboxing-original.json")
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
	count := 0
	for _, handler := range fixture.Handlers {
		plan, ok := CompileLiveHandler(handler.Source)
		if !ok {
			t.Fatal("unsupported boxing fixture")
		}
		for _, expected := range handler.Cases {
			count++
			mode := expected["mode"].(string)
			t.Run(fmt.Sprintf("%d/%s", handler.Opcode, mode), func(t *testing.T) {
				actual := executeBoxingFixture(t, handler.Opcode, mode, plan)
				b, err := json.Marshal(actual)
				if err != nil {
					t.Fatal(err)
				}
				var normalized map[string]any
				if err = json.Unmarshal(b, &normalized); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(normalized, expected) {
					a, _ := json.Marshal(normalized)
					e, _ := json.Marshal(expected)
					t.Fatalf("Go %s\nNode %s", a, e)
				}
			})
		}
	}
	if count != 45 {
		t.Fatal("incomplete boxing fixture")
	}
}
