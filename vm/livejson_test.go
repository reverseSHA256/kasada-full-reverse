package vm

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"
)

func jsonWire(v LiveValue) map[string]any {
	if v.Object != nil {
		kind := "object"
		if liveIsCallable(v) {
			kind = "function"
		}
		return map[string]any{"kind": kind}
	}
	if v.Symbol != nil {
		return map[string]any{"kind": "symbol"}
	}
	switch v.Primitive.Kind {
	case KindString:
		return map[string]any{"kind": "string", "units": UTF16Units(v.Primitive.Str)}
	case KindNumber:
		if math.IsNaN(v.Primitive.Num) {
			return map[string]any{"kind": "number", "special": "nan"}
		}
		return map[string]any{"kind": "number", "bits": fmt.Sprintf("%016x", math.Float64bits(v.Primitive.Num))}
	case KindBoolean:
		return map[string]any{"kind": "boolean", "value": v.Primitive.Bool}
	case KindNull:
		return map[string]any{"kind": "null"}
	default:
		return map[string]any{"kind": "undefined"}
	}
}
func jsonDescribe(t *testing.T, r *LiveCoreRealm, v LiveValue) any {
	t.Helper()
	if v.Object == nil || liveIsCallable(v) {
		return jsonWire(v)
	}
	own := v.Object.(LiveOwnPropertyObject)
	enumerable := v.Object.(LiveOrdinaryEnumerable)
	proto, err := enumerable.GetPrototypeOf()
	if err != nil {
		t.Fatal(err)
	}
	prototype := "other"
	switch proto.Object {
	case r.ObjectPrototype:
		prototype = "Object.prototype"
	case r.ArrayPrototype:
		prototype = "Array.prototype"
	case nil:
		if proto.Primitive.Kind == KindNull {
			prototype = "null"
		}
	}
	kind := "object"
	if _, ok := v.Object.(*LiveArray); ok {
		kind = "array"
	}
	keys, err := enumerable.OrdinaryOwnKeys()
	if err != nil {
		t.Fatal(err)
	}
	properties := []any{}
	for _, key := range keys {
		d, present, err := own.OwnProperty(key)
		if err != nil || !present {
			t.Fatal("descriptor missing", err)
		}
		p := map[string]any{"key": jsonWire(key), "enumerable": d.Enumerable, "configurable": d.Configurable}
		if d.Accessor {
			p["accessor"] = true
		} else {
			p["writable"] = d.Writable
			p["value"] = jsonDescribe(t, r, d.Value)
		}
		properties = append(properties, p)
	}
	return map[string]any{"kind": kind, "prototype": prototype, "own": properties}
}

func executeJSONFixture(t *testing.T, mode string, plan LiveHandlerPlan) map[string]any {
	t.Helper()
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	undef := LivePrimitive(Undefined())
	null := LivePrimitive(Null())
	object := func() LiveValue {
		o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: o}
	}
	function := func(name string, body func(LiveValue, []LiveValue) (LiveValue, error)) LiveValue {
		f, err := r.NativeFunction(name, 0, false, body)
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: f}
	}
	set := func(o, key, value LiveValue) {
		if err := o.Object.Set(key, value); err != nil {
			t.Fatal(err)
		}
	}
	get := func(o LiveValue, key string) LiveValue {
		v, err := o.Object.Get(str(key))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	array := func(values ...LiveValue) LiveValue {
		v, err := r.arrayValues(values)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	pair := func() LiveValue { o := object(); set(o, str("b"), num(2)); set(o, str("a"), num(1)); return o }
	ab := func() LiveValue { o := object(); set(o, str("a"), num(1)); set(o, str("b"), num(2)); return o }
	accessor := func(o LiveValue, key string, body func(LiveValue, []LiveValue) (LiveValue, error)) {
		_, err := o.Object.(LiveOwnPropertyObject).DefineOwnProperty(str(key), LiveProperty{Accessor: true, Getter: function("get "+key, body), Enumerable: true, Configurable: true})
		if err != nil {
			t.Fatal(err)
		}
	}
	construct := func(f *LiveFunction, args ...LiveValue) LiveValue {
		v, err := f.Construct(args)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	events := []any{}
	conversion := func(label string, value LiveValue) LiveValue {
		o := object()
		set(o, LiveToPrimitiveKey(), function("[Symbol.toPrimitive]", func(_ LiveValue, a []LiveValue) (LiveValue, error) {
			events = append(events, label+":"+a[0].Primitive.Str)
			return value, nil
		}))
		return o
	}
	keys := func(v LiveValue) []string {
		owner := v.Object.(LiveOwnPropertyObject)
		names, err := v.Object.(LiveOrdinaryEnumerable).OrdinaryOwnKeys()
		if err != nil {
			t.Fatal(err)
		}
		result := []string{}
		for _, name := range names {
			if name.Symbol != nil {
				continue
			}
			d, present, err := owner.OwnProperty(name)
			if err != nil {
				t.Fatal(err)
			}
			if present && d.Enumerable {
				result = append(result, name.Primitive.Str)
			}
		}
		return result
	}
	deleteKey := func(o LiveValue, key string) {
		if _, err := o.Object.(LiveDeletable).Delete(str(key)); err != nil {
			t.Fatal(err)
		}
	}
	reviver := function("reviver", func(this LiveValue, a []LiveValue) (LiveValue, error) {
		key, value := a[0].Primitive.Str, a[1]
		var context any = map[string]any{"kind": "undefined"}
		if len(a) > 2 {
			context = map[string]any{"keys": keys(a[2]), "source": jsonWire(get(a[2], "source"))}
		}
		events = append(events, map[string]any{"callback": "reviver", "key": key, "value": jsonWire(value), "holder_keys": keys(this), "argc": len(a), "context": context})
		if mode == "parse-reviver-delete" && (key == "a" || key == "1") {
			return undef, nil
		}
		if mode == "parse-reviver-replace" && key == "" {
			return num(73), nil
		}
		if mode == "parse-reviver-mutation" && key == "a" {
			set(this, str("b"), num(99))
		}
		if mode == "parse-reviver-signed-zero" && key == "a" {
			set(this, str("b"), num(0))
		}
		if mode == "parse-reviver-throw" && key == "a" {
			return LiveValue{}, &LiveThrown{Value: num(53)}
		}
		return value, nil
	})
	replacer := function("replacer", func(this LiveValue, a []LiveValue) (LiveValue, error) {
		key, value := a[0].Primitive.Str, a[1]
		events = append(events, map[string]any{"callback": "replacer", "key": key, "value": jsonWire(value), "holder_keys": keys(this), "argc": len(a)})
		if mode == "stringify-replacer-delete" && key == "a" {
			return undef, nil
		}
		if mode == "stringify-replacer-mutation" && key == "a" {
			deleteKey(this, "b")
			set(this, str("c"), num(3))
		}
		if mode == "stringify-replacer-cycle-removal" && key == "self" {
			return undef, nil
		}
		return value, nil
	})
	target := get(LiveValue{Object: r.JSON}, "parse")
	args := []LiveValue{str(`{"b":2,"a":1}`)}
	if strings.HasPrefix(mode, "parse-") {
		switch mode {
		case "parse-basic":
		case "parse-array":
			args = []LiveValue{str(` [true,false,null,"😀",{"x":1}] `)}
		case "parse-negative-zero":
			args = []LiveValue{str("-0")}
		case "parse-overflow":
			args = []LiveValue{str("1e400")}
		case "parse-underflow":
			args = []LiveValue{str("-1e-400")}
		case "parse-rounding":
			args = []LiveValue{str("9007199254740993")}
		case "parse-duplicate":
			args = []LiveValue{str(`{"a":1,"b":2,"a":3}`)}
		case "parse-proto":
			args = []LiveValue{str(`{"__proto__":{"polluted":true},"constructor":1}`)}
		case "parse-surrogates":
			args = []LiveValue{str(`["\ud800","\udc00","\ud83d\ude00","\u2028"]`)}
		case "parse-input-object":
			args = []LiveValue{conversion("input", str(`{"a":1}`))}
		case "parse-symbol":
			args = []LiveValue{{Symbol: NewLiveSymbol("input")}}
		case "parse-empty":
			args = []LiveValue{str("")}
		case "parse-leading-zero":
			args = []LiveValue{str("01")}
		case "parse-trailing-comma":
			args = []LiveValue{str("[1,]")}
		case "parse-trailing-text":
			args = []LiveValue{str("true false")}
		case "parse-control":
			args = []LiveValue{str("\"a\nb\"")}
		case "parse-invalid-escape":
			args = []LiveValue{str(`"\x20"`)}
		case "parse-invalid-number":
			args = []LiveValue{str("1.")}
		case "parse-bom":
			args = []LiveValue{str("\ufeff{}")}
		case "parse-reviver-ignored":
			args = []LiveValue{str(`{"a":1}`), {Symbol: NewLiveSymbol("ignored")}}
		case "parse-reviver-order":
			args = []LiveValue{str(`{"2":2,"a":[1,2],"b":null}`), reviver}
		case "parse-reviver-delete":
			args = []LiveValue{str(`{"a":1,"b":[1,2,3]}`), reviver}
		case "parse-reviver-replace", "parse-reviver-throw":
			args = []LiveValue{str(`{"a":1}`), reviver}
			if mode == "parse-reviver-throw" {
				args[0] = str(`{"a":1,"b":2}`)
			}
		case "parse-reviver-source":
			args = []LiveValue{str(` {"a":9007199254740993,"b":"\u0061"} `), reviver}
		case "parse-reviver-mutation":
			args = []LiveValue{str(`{"a":1,"b":2}`), reviver}
		case "parse-reviver-signed-zero":
			args = []LiveValue{str(`{"a":1,"b":-0}`), reviver}
		default:
			t.Fatal("unknown JSON parse mode", mode)
		}
	} else {
		target = get(LiveValue{Object: r.JSON}, "stringify")
		args = []LiveValue{pair()}
		switch mode {
		case "stringify-basic":
		case "stringify-order":
			o := object()
			set(o, str("b"), num(2))
			set(o, str("10"), str("ten"))
			set(o, str("2"), str("two"))
			set(o, str("a"), num(1))
			set(o, LiveValue{Symbol: NewLiveSymbol("skip")}, num(9))
			args[0] = o
		case "stringify-sparse":
			a, err := r.newArray([]LiveValue{num(5)})
			if err != nil {
				t.Fatal(err)
			}
			set(a, str("1"), undef)
			set(a, str("2"), function("", func(LiveValue, []LiveValue) (LiveValue, error) { return undef, nil }))
			set(a, str("3"), LiveValue{Symbol: NewLiveSymbol("skip")})
			set(a, str("4"), null)
			args[0] = a
		case "stringify-inherited":
			a, err := r.newArray([]LiveValue{num(2)})
			if err != nil {
				t.Fatal(err)
			}
			p, err := NewLiveOrdinaryObject(LiveValue{Object: r.ArrayPrototype}, r.Coercion)
			if err != nil {
				t.Fatal(err)
			}
			set(LiveValue{Object: p}, str("0"), str("P"))
			if _, err = a.Object.(*LiveArray).SetPrototypeOf(LiveValue{Object: p}); err != nil {
				t.Fatal(err)
			}
			set(a, str("extra"), num(9))
			args[0] = a
		case "stringify-unicode":
			args[0] = str(UTF16String([]uint16{0xd800, 0xdc00, 0xd800, '|', 0xdc00, '|', 0x2028, 0x2029, '\b', '\f', '\n', '\r', '\t', '"', '\\', 1}))
		case "stringify-undefined":
			args[0] = undef
		case "stringify-symbol":
			args[0] = LiveValue{Symbol: NewLiveSymbol("skip")}
		case "stringify-function":
			args[0] = function("", func(LiveValue, []LiveValue) (LiveValue, error) { return undef, nil })
		case "stringify-nonfinite":
			args[0] = array(num(math.NaN()), num(math.Inf(1)), num(math.Inf(-1)))
		case "stringify-negative-zero":
			args[0] = num(math.Copysign(0, -1))
		case "stringify-null":
			args[0] = null
		case "stringify-boxes":
			args[0] = array(construct(r.Number, num(3)), construct(r.String, str("x")), construct(r.Boolean, LivePrimitive(Bool(false))))
		case "stringify-box-number-hook":
			n := construct(r.Number, num(3))
			set(n, str("valueOf"), function("valueOf", func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "number:valueOf")
				return num(9), nil
			}))
			args[0] = n
		case "stringify-box-boolean-hook":
			b := construct(r.Boolean, LivePrimitive(Bool(false)))
			set(b, str("valueOf"), function("valueOf", func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "unexpected:boolean:valueOf")
				return LivePrimitive(Bool(true)), nil
			}))
			args[0] = b
		case "stringify-symbol-box":
			box, err := r.ToObject(LiveValue{Symbol: NewLiveSymbol("tag")})
			if err != nil {
				t.Fatal(err)
			}
			args[0] = box
		case "stringify-function-toJSON":
			f := function("", func(LiveValue, []LiveValue) (LiveValue, error) { return undef, nil })
			set(f, str("toJSON"), function("toJSON", func(_ LiveValue, a []LiveValue) (LiveValue, error) {
				events = append(events, "toJSON:"+a[0].Primitive.Str)
				return num(7), nil
			}))
			args[0] = f
		case "stringify-toJSON":
			inner := object()
			set(inner, str("toJSON"), function("toJSON", func(_ LiveValue, a []LiveValue) (LiveValue, error) {
				events = append(events, "toJSON:"+a[0].Primitive.Str)
				return num(7), nil
			}))
			o := object()
			set(o, str("a"), inner)
			args = []LiveValue{o, replacer}
		case "stringify-toJSON-getter":
			o := object()
			accessor(o, "toJSON", func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "toJSON:get")
				return function("", func(_ LiveValue, a []LiveValue) (LiveValue, error) {
					events = append(events, "toJSON:"+a[0].Primitive.Str)
					v := object()
					set(v, str("a"), num(1))
					return v, nil
				}), nil
			})
			args[0] = o
		case "stringify-toJSON-throw":
			o := object()
			set(o, str("toJSON"), function("toJSON", func(_ LiveValue, a []LiveValue) (LiveValue, error) {
				events = append(events, "toJSON:"+a[0].Primitive.Str)
				return LiveValue{}, &LiveThrown{Value: num(53)}
			}))
			args[0] = o
		case "stringify-toJSON-noncallable":
			o := object()
			set(o, str("a"), num(1))
			set(o, str("toJSON"), num(7))
			args[0] = o
		case "stringify-replacer-order":
			o := object()
			set(o, str("a"), num(1))
			set(o, str("b"), array(num(2)))
			args = []LiveValue{o, replacer}
		case "stringify-replacer-delete", "stringify-replacer-mutation":
			args = []LiveValue{ab(), replacer}
		case "stringify-replacer-cycle-removal":
			o := object()
			set(o, str("a"), num(1))
			set(o, str("self"), o)
			args = []LiveValue{o, replacer}
		case "stringify-list":
			o := ab()
			set(o, str("c"), num(3))
			args = []LiveValue{o, array(str("b"), str("a"), str("b"), LivePrimitive(Bool(true)), LiveValue{Symbol: NewLiveSymbol("skip")})}
		case "stringify-list-order":
			o := object()
			set(o, str("a"), ab())
			set(o, str("b"), num(3))
			args = []LiveValue{o, array(str("b"), str("a"))}
		case "stringify-list-coercion":
			key := construct(r.String, str("a"))
			set(key, str("toString"), function("toString", func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "key:toString")
				return str("b"), nil
			}))
			args = []LiveValue{ab(), array(key, construct(r.Number, num(1)), conversion("ignored", str("a")))}
		case "stringify-space-number":
			o := object()
			set(o, str("a"), array(num(1), num(2)))
			set(o, str("b"), object())
			args = []LiveValue{o, null, num(2.8)}
		case "stringify-space-infinity", "stringify-space-string", "stringify-space-surrogate", "stringify-space-object":
			o := object()
			set(o, str("a"), num(1))
			space := num(math.Inf(1))
			switch mode {
			case "stringify-space-string":
				space = str("0123456789ignored")
			case "stringify-space-surrogate":
				space = str("123456789😀")
			case "stringify-space-object":
				space = construct(r.Number, num(2))
				set(space, str("valueOf"), function("valueOf", func(LiveValue, []LiveValue) (LiveValue, error) {
					events = append(events, "space:valueOf")
					return num(3), nil
				}))
			}
			args = []LiveValue{o, null, space}
		case "stringify-getter-mutation":
			o := object()
			accessor(o, "a", func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "get:a")
				deleteKey(o, "b")
				set(o, str("c"), num(3))
				return num(1), nil
			})
			set(o, str("b"), num(2))
			args[0] = o
		case "stringify-array-shrink":
			a := array(num(1), num(2), num(3))
			accessor(a, "0", func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "get:0")
				set(a, str("length"), num(1))
				return num(1), nil
			})
			args[0] = a
		case "stringify-cycle":
			o := object()
			set(o, str("self"), o)
			args[0] = o
		case "stringify-getter-throw":
			o := object()
			accessor(o, "a", func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "get:a")
				return LiveValue{}, &LiveThrown{Value: num(53)}
			})
			accessor(o, "b", func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "unexpected:get:b")
				return num(2), nil
			})
			args[0] = o
		case "stringify-number-formats":
			args[0] = array(num(1e-7), num(1e-6), num(1e20), num(1e21), num(0.0000012345), num(12345678901234567000))
		default:
			t.Fatal("unknown JSON stringify mode", mode)
		}
	}
	list := array(args...)
	input := []LiveValue{{Object: r.JSON}, target, list}
	cursor := 0
	h := r.HandlerIO()
	h.Calls = &LiveCallRuntime{MetadataKey: str("metadata")}
	h.Read = func(string) (LiveValue, error) {
		events = append(events, "read:value")
		if cursor >= len(input) {
			return LiveValue{}, fmt.Errorf("JSON fixture underflow")
		}
		v := input[cursor]
		cursor++
		return v, nil
	}
	h.Store = func(LiveValue) error { return fmt.Errorf("unexpected JSON fixture destination") }
	state := &LiveControlState{Frame: &LiveControlFrame{PC: num(1), Scope: &LiveScope{}, Result: str("old")}}
	_, runErr := plan.Execute(h, state, [4]LiveValue{})
	returned := undef
	errorText := ""
	if runErr == nil {
		returned = state.Frame.Result
	} else {
		var thrown *LiveThrown
		if !errors.As(runErr, &thrown) {
			errorText = "go-error:" + runErr.Error()
		} else if _, ok := thrown.Value.Object.(*LiveErrorObject); ok {
			errorText = "error:" + get(thrown.Value, "name").Primitive.Str
		} else {
			errorText = liveValueType(thrown.Value) + ":" + toString(thrown.Value.Primitive)
		}
	}
	return map[string]any{"opcode": 167, "mode": mode, "events": events, "consumed": cursor, "result": jsonDescribe(t, r, returned), "error": errorText}
}

func TestLiveJSONMatchesOriginalHandlers(t *testing.T) {
	b, err := os.ReadFile("testdata/livejson-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Handlers []struct {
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
			t.Fatal("unsupported JSON original handler")
		}
		for _, expected := range handler.Cases {
			count++
			mode := expected["mode"].(string)
			t.Run(mode, func(t *testing.T) {
				actual := executeJSONFixture(t, mode, plan)
				b, err := json.Marshal(actual)
				if err != nil {
					t.Fatal(err)
				}
				var normalized map[string]any
				if err = json.Unmarshal(b, &normalized); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(normalized, expected) {
					e, _ := json.Marshal(expected)
					t.Fatalf("Go %s\nNode %s", b, e)
				}
			})
		}
	}
	if count != 64 {
		t.Fatal("incomplete original JSON fixture", count)
	}
}
