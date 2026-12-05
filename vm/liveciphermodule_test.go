package vm

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func moduleWire(v LiveValue) string {
	if v.Symbol != nil {
		return "symbol:Symbol(" + v.Symbol.Description() + ")"
	}
	return binaryWire(v)
}

func moduleProps(t *testing.T, v LiveValue) []any {
	t.Helper()
	keys, err := liveOwnKeys(v.Object)
	if err != nil {
		t.Fatal(err)
	}
	props := []any{}
	for _, k := range keys {
		d, exists, e := liveOwnDescriptor(v.Object, k)
		if e != nil || !exists {
			t.Fatal(exists, e)
		}
		p := map[string]any{"key": moduleWire(k), "enumerable": d.Enumerable, "configurable": d.Configurable}
		if d.Accessor {
			p["get"], p["set"] = moduleWire(d.Getter), moduleWire(d.Setter)
		} else {
			p["value"], p["writable"] = moduleWire(d.Value), d.Writable
		}
		props = append(props, p)
	}
	return props
}

func moduleDescribe(t *testing.T, r *LiveCoreRealm, v LiveValue) any {
	t.Helper()
	get := func(o LiveValue, k string) LiveValue {
		x, e := r.GetProperty(o, LivePrimitive(String(k)))
		if e != nil {
			t.Fatal(e)
		}
		return x
	}
	if liveIsCallable(v) {
		proto, e := livePrototype(v.Object)
		if e != nil {
			t.Fatal(e)
		}
		source, ok := v.Object.(interface{ FunctionSource() string })
		if !ok {
			t.Fatal("missing source")
		}
		p := get(v, "prototype")
		return map[string]any{"kind": "function", "name": get(v, "name").Primitive.Str, "length": get(v, "length").Primitive.Num, "source": source.FunctionSource(), "function_prototype": proto.Object == r.FunctionPrototype, "own": moduleProps(t, v), "prototype_constructor": p.Object != nil && get(p, "constructor").Object == v.Object}
	}
	if _, ok := v.Object.(*LiveArray); ok {
		length := get(v, "length").Primitive.Num
		values := []any{}
		for i := 0; i < int(length); i++ {
			values = append(values, moduleDescribe(t, r, get(v, strconv.Itoa(i))))
		}
		return map[string]any{"kind": "array", "length": length, "own": moduleProps(t, v), "values": values}
	}
	if v.Object != nil {
		return map[string]any{"kind": "object", "own": moduleProps(t, v)}
	}
	return moduleWire(v)
}

func executeCipherModuleFixture(t *testing.T, mode string, plan LiveHandlerPlan) map[string]any {
	t.Helper()
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	undef := LivePrimitive(Undefined())
	get := func(o LiveValue, k string) LiveValue {
		x, e := r.GetProperty(o, str(k))
		if e != nil {
			t.Fatal(e)
		}
		return x
	}
	set := func(o LiveValue, k string, v LiveValue) {
		if e := r.SetProperty(o, str(k), v); e != nil {
			t.Fatal(e)
		}
	}
	object := func() LiveValue {
		o, e := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if e != nil {
			t.Fatal(e)
		}
		return LiveValue{Object: o}
	}
	array := func(v ...LiveValue) LiveValue {
		a, e := r.arrayValues(v)
		if e != nil {
			t.Fatal(e)
		}
		return a
	}
	function := func(body func(LiveValue, []LiveValue) (LiveValue, error)) LiveValue {
		f, e := r.NativeFunction("", 0, false, body)
		if e != nil {
			t.Fatal(e)
		}
		return LiveValue{Object: f}
	}
	call := func(f, receiver LiveValue, args ...LiveValue) LiveValue {
		v, e := liveInvoke(f, receiver, args)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	events := []any{}
	log := func(s string) { events = append(events, s) }
	convert := func(label string, value LiveValue, throws bool) LiveValue {
		o := object()
		f := function(func(_ LiveValue, a []LiveValue) (LiveValue, error) {
			log(label + ":" + a[0].Primitive.Str)
			if throws {
				return LiveValue{}, &LiveThrown{Value: num(53)}
			}
			return value, nil
		})
		if e := o.Object.Set(LiveToPrimitiveKey(), f); e != nil {
			t.Fatal(e)
		}
		return o
	}
	watch := func(o LiveValue, k, label string, body func() (LiveValue, error)) {
		f := function(func(LiveValue, []LiveValue) (LiveValue, error) { log(label); return body() })
		ok, e := o.Object.(LiveOwnPropertyObject).DefineOwnProperty(str(k), LiveProperty{Accessor: true, Getter: f, Setter: undef, Enumerable: true, Configurable: true})
		if e != nil || !ok {
			t.Fatal(ok, e)
		}
	}
	clone := func(a LiveValue, n int) LiveValue {
		o := object()
		for i := 0; i < n; i++ {
			set(o, strconv.Itoa(i), get(a, strconv.Itoa(i)))
		}
		return o
	}
	compiled := call(LiveValue{Object: r.Function}, undef, str(liveCipherFactoryBody))
	factory := call(compiled, undef)
	exports := call(factory, undef)
	keyValues := make([]LiveValue, 16)
	ivValues := make([]LiveValue, 8)
	for i := range keyValues {
		keyValues[i] = num(0)
	}
	for i := range ivValues {
		ivValues[i] = num(0)
	}
	key, iv := array(keyValues...), array(ivValues...)
	message := array(num(3), num(20), num(37), num(54), num(71), num(88), num(105), num(122), num(139))
	target, receiver := get(exports, "0"), undef
	args := []LiveValue{key, iv, message}
	destination := undef
	switch mode {
	case "compile":
		target = LiveValue{Object: r.Function}
		args = []LiveValue{str(liveCipherFactoryBody)}
	case "compile-body-convert":
		target = LiveValue{Object: r.Function}
		args = []LiveValue{convert("body", str(liveCipherFactoryBody), false)}
	case "compile-empty-param":
		target = LiveValue{Object: r.Function}
		args = []LiveValue{convert("param", str(""), false), convert("body", str(liveCipherFactoryBody), false)}
	case "compile-symbol-param":
		target = LiveValue{Object: r.Function}
		args = []LiveValue{{Symbol: NewLiveSymbol("p")}, convert("unexpected:body", str(liveCipherFactoryBody), false)}
	case "compile-body-throw":
		target = LiveValue{Object: r.Function}
		args = []LiveValue{convert("body", str(liveCipherFactoryBody), true)}
	case "factory":
		target = compiled
		args = nil
	case "exports", "factory-identities":
		target = factory
		args = nil
	case "read-basic", "read-second", "read-negative", "read-arraylike", "read-string", "read-index-convert", "read-getters", "read-convert-order", "read-mutate", "read-symbol", "read-throw":
		target = get(exports, "2")
		message = array(num(1), num(2), num(3), num(4), num(5), num(6), num(7), num(8), num(9))
		args = []LiveValue{message, num(0)}
		switch mode {
		case "read-second":
			args[1] = num(1)
		case "read-negative":
			args[1] = num(-1)
			set(message, "-8", num(3))
		case "read-arraylike":
			message = object()
			for k, v := range map[string]LiveValue{"0": num(257), "1": num(-1), "2": str("3"), "3": num(4), "4": num(5), "length": num(8)} {
				set(message, k, v)
			}
			args[0] = message
		case "read-string":
			args[0] = str("12345678")
		case "read-index-convert":
			args[1] = convert("index", num(0), false)
		case "read-getters":
			for j := 0; j < 8; j++ {
				index := j
				watch(message, strconv.Itoa(j), fmt.Sprint("get:", j), func() (LiveValue, error) { return num(float64(index + 1)), nil })
			}
		case "read-convert-order":
			set(message, "0", convert("zero", num(1), false))
			watch(message, "1", "get:1", func() (LiveValue, error) { return num(2), nil })
			set(message, "2", convert("two", num(3), false))
		case "read-mutate":
			watch(message, "0", "get:0", func() (LiveValue, error) { set(message, "1", num(99)); return num(1), nil })
		case "read-symbol":
			set(message, "0", LiveValue{Symbol: NewLiveSymbol("v")})
			watch(message, "1", "unexpected:get:1", func() (LiveValue, error) { return num(2), nil })
		case "read-throw":
			watch(message, "2", "throw:2", func() (LiveValue, error) { return LiveValue{}, &LiveThrown{Value: num(53)} })
		}
	case "chain", "chain-key-getters", "chain-key-string", "chain-input-order", "chain-output-setter", "chain-output-throw", "chain-index-convert":
		target = get(exports, "1")
		destination = array()
		previous, pair := array(num(0), num(0)), array(num(1), num(2))
		args = []LiveValue{key, previous, pair, destination, num(0)}
		switch mode {
		case "chain-key-getters":
			for j := 0; j < 4; j++ {
				index := j
				watch(key, strconv.Itoa(j), fmt.Sprint("key:", j), func() (LiveValue, error) { return num(float64(index)), nil })
			}
		case "chain-key-string":
			set(key, "0", str("4"))
		case "chain-input-order":
			watch(previous, "0", "previous:0", func() (LiveValue, error) { return convert("previous-value", num(0), false), nil })
			watch(previous, "1", "previous:1", func() (LiveValue, error) { return num(0), nil })
			watch(pair, "0", "pair:0", func() (LiveValue, error) { return convert("pair-value", num(1), false), nil })
			watch(pair, "1", "pair:1", func() (LiveValue, error) { return num(2), nil })
		case "chain-output-setter", "chain-output-throw":
			destination = object()
			args[3] = destination
			f := function(func(_ LiveValue, a []LiveValue) (LiveValue, error) {
				log("set:1:" + toString(a[0].Primitive))
				if mode == "chain-output-throw" {
					return LiveValue{}, &LiveThrown{Value: num(53)}
				}
				return undef, nil
			})
			_, e := destination.Object.(LiveOwnPropertyObject).DefineOwnProperty(str("1"), LiveProperty{Accessor: true, Getter: undef, Setter: f, Enumerable: true, Configurable: true})
			if e != nil {
				t.Fatal(e)
			}
		case "chain-index-convert":
			args[4] = convert("index", num(0), false)
		}
	case "encrypt-empty":
		message = array()
		args[2] = message
	case "encrypt-typed":
		var e error
		key, e = r.constructUint8([]LiveValue{key})
		if e != nil {
			t.Fatal(e)
		}
		iv, e = r.constructUint8([]LiveValue{iv})
		if e != nil {
			t.Fatal(e)
		}
		message, e = r.constructUint8([]LiveValue{message})
		if e != nil {
			t.Fatal(e)
		}
		args = []LiveValue{key, iv, message}
	case "encrypt-length-getters":
		key = clone(key, 16)
		iv = clone(iv, 8)
		message = clone(message, 9)
		watch(key, "length", "key:length", func() (LiveValue, error) { return num(16), nil })
		watch(iv, "length", "iv:length", func() (LiveValue, error) { return num(8), nil })
		watch(message, "length", "message:length", func() (LiveValue, error) { return num(9), nil })
		args = []LiveValue{key, iv, message}
	case "encrypt-length-object":
		message = clone(message, 9)
		watch(message, "length", "message:length", func() (LiveValue, error) { return convert("length", num(9), false), nil })
		args[2] = message
	case "encrypt-key-length-object":
		key = clone(key, 16)
		set(key, "length", convert("unexpected:key-length", num(16), false))
		args[0] = key
	case "encrypt-short-key", "error-replaced":
		set(key, "length", num(15))
	case "encrypt-short-iv":
		set(iv, "length", num(7))
	case "encrypt-key-string":
		set(key, "0", str("4"))
	case "encrypt-key-convert":
		set(key, "0", convert("key-zero", num(4), false))
	case "encrypt-message-convert":
		set(message, "0", convert("message-zero", num(3), false))
		watch(message, "1", "message:1", func() (LiveValue, error) { return num(20), nil })
	case "encrypt-message-mutate":
		watch(message, "0", "message:0", func() (LiveValue, error) { set(message, "1", num(99)); return num(3), nil })
	case "encrypt-message-throw":
		watch(message, "0", "message:0", func() (LiveValue, error) { return LiveValue{}, &LiveThrown{Value: num(53)} })
	}
	mathValue, arrayProto := LiveValue{Object: r.Math}, LiveValue{Object: r.ArrayPrototype}
	savedCeil, savedPush, savedSplice := get(mathValue, "ceil"), get(arrayProto, "push"), get(arrayProto, "splice")
	if mode == "ceil-get-mutate" {
		watch(mathValue, "ceil", "ceil:get", func() (LiveValue, error) { set(message, "length", num(1)); return savedCeil, nil })
	}
	if mode == "ceil-call-mutate" {
		set(mathValue, "ceil", function(func(_ LiveValue, a []LiveValue) (LiveValue, error) {
			log("ceil:call:" + toString(a[0].Primitive))
			set(message, "0", num(77))
			return liveInvoke(savedCeil, undef, a)
		}))
	}
	if strings.HasPrefix(mode, "push-") {
		f := function(func(this LiveValue, _ []LiveValue) (LiveValue, error) {
			log("push:get:" + toString(get(this, "length").Primitive))
			if mode == "push-throw" {
				return LiveValue{}, &LiveThrown{Value: num(53)}
			}
			if mode == "push-get-mutate" {
				set(message, "length", num(0))
			}
			return function(func(this LiveValue, a []LiveValue) (LiveValue, error) {
				log("push:call")
				return liveInvoke(savedPush, this, a)
			}), nil
		})
		_, e := r.ArrayPrototype.DefineOwnProperty(str("push"), LiveProperty{Accessor: true, Getter: f, Setter: undef, Configurable: true})
		if e != nil {
			t.Fatal(e)
		}
	}
	if mode == "splice-get" {
		watch(arrayProto, "splice", "splice:get", func() (LiveValue, error) { return savedSplice, nil })
	}
	if mode == "splice-throw" {
		set(arrayProto, "splice", function(func(LiveValue, []LiveValue) (LiveValue, error) {
			log("splice:throw")
			return LiveValue{}, &LiveThrown{Value: num(53)}
		}))
	}
	if mode == "error-replaced" {
		f, e := NewLiveFunction(r.Functions, LiveFunctionOptions{Constructor: true}, func(_ LiveValue, a []LiveValue) (LiveValue, error) {
			log("Error:" + a[0].Primitive.Str)
			o := object()
			set(o, "name", str("Custom"))
			set(o, "message", a[0])
			return o, nil
		})
		if e != nil {
			t.Fatal(e)
		}
		set(LiveValue{Object: r.Global}, "Error", LiveValue{Object: f})
	}
	input := []LiveValue{receiver, target, array(args...)}
	cursor := 0
	state := &LiveControlState{Frame: &LiveControlFrame{Result: str("old")}}
	h := r.HandlerIO()
	h.Calls = &LiveCallRuntime{MetadataKey: str("metadata")}
	h.Read = func(string) (LiveValue, error) {
		log("read:value")
		if cursor >= len(input) {
			return LiveValue{}, fmt.Errorf("underflow")
		}
		v := input[cursor]
		cursor++
		return v, nil
	}
	h.Store = func(LiveValue) error { return fmt.Errorf("unexpected destination") }
	_, runErr := plan.Execute(h, state, [4]LiveValue{})
	returned := undef
	if runErr == nil {
		returned = state.Frame.Result
	}
	// Restore observers before inspecting results, just as the original harness.
	for _, item := range []struct {
		o LiveObject
		k string
		v LiveValue
	}{{r.ArrayPrototype, "push", savedPush}, {r.ArrayPrototype, "splice", savedSplice}, {r.Math, "ceil", savedCeil}} {
		_, e := item.o.(LiveOwnPropertyObject).DefineOwnProperty(str(item.k), LiveProperty{Value: item.v, Writable: true, Configurable: true})
		if e != nil {
			t.Fatal(e)
		}
	}
	errorText, errorMessage := "", ""
	if runErr != nil {
		var thrown *LiveThrown
		if !errors.As(runErr, &thrown) {
			errorText = "go-error:" + runErr.Error()
		} else {
			n := undef
			if thrown.Value.Object != nil {
				n = get(thrown.Value, "name")
			}
			if n.Object == nil && n.Primitive.Kind == KindString && n.Primitive.Str != "" {
				errorText = "error:" + n.Primitive.Str
				m := get(thrown.Value, "message")
				if m.Primitive.Kind != KindUndefined {
					errorMessage = toString(m.Primitive)
				}
			} else {
				errorText = moduleWire(thrown.Value)
			}
		}
	}
	var extra any
	if mode == "factory-identities" && returned.Object != nil {
		other := call(factory, undef)
		fresh := true
		for i := 0; i < 3; i++ {
			if get(other, strconv.Itoa(i)).Object == get(returned, strconv.Itoa(i)).Object {
				fresh = false
			}
		}
		extra = map[string]any{"array_fresh": other.Object != returned.Object, "functions_fresh": fresh, "functions_distinct": get(returned, "0").Object != get(returned, "1").Object && get(returned, "1").Object != get(returned, "2").Object && get(returned, "0").Object != get(returned, "2").Object}
	}
	messageDescription := any(moduleWire(message))
	if message.Object != nil {
		messageDescription = moduleProps(t, message)
	}
	return map[string]any{"opcode": 167, "mode": mode, "events": events, "consumed": cursor, "result": moduleDescribe(t, r, returned), "error": errorText, "error_message": errorMessage, "destination": moduleDescribe(t, r, destination), "message": messageDescription, "extra": extra}
}

func TestLiveCipherModuleMatchesOriginalHandler(t *testing.T) {
	b, err := os.ReadFile("testdata/liveciphermodule-original.json")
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
	for _, h := range fixture.Handlers {
		plan, ok := CompileLiveHandler(h.Source)
		if !ok {
			t.Fatal("missing original plan")
		}
		for _, expected := range h.Cases {
			count++
			mode := expected["mode"].(string)
			t.Run(mode, func(t *testing.T) {
				actual := executeCipherModuleFixture(t, mode, plan)
				b, e := json.Marshal(actual)
				if e != nil {
					t.Fatal(e)
				}
				var normalized map[string]any
				if e = json.Unmarshal(b, &normalized); e != nil {
					t.Fatal(e)
				}
				if !reflect.DeepEqual(normalized, expected) {
					want, _ := json.Marshal(expected)
					t.Fatalf("Go %s\nNode %s", b, want)
				}
			})
		}
	}
	if count != 47 {
		t.Fatal("incomplete original cipher module fixture", count)
	}
}

func TestLiveCipherModuleMatchesOriginalByteVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/livecipher-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name                     string
			Key, IV, Message, Result []byte
			Typed                    bool
			Error                    string
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := r.Function.Call(LivePrimitive(Undefined()), []LiveValue{LivePrimitive(String(liveCipherFactoryBody))})
	if err != nil {
		t.Fatal(err)
	}
	factory, err := liveInvoke(compiled, LivePrimitive(Undefined()), nil)
	if err != nil {
		t.Fatal(err)
	}
	exports, err := liveInvoke(factory, LivePrimitive(Undefined()), nil)
	if err != nil {
		t.Fatal(err)
	}
	encrypt, err := exports.Object.Get(LivePrimitive(String("0")))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range fixture.Cases {
		t.Run(c.Name, func(t *testing.T) {
			input := []LiveValue{}
			for _, bytes := range [][]byte{c.Key, c.IV, c.Message} {
				values := make([]LiveValue, len(bytes))
				for i, b := range bytes {
					values[i] = LivePrimitive(Number(float64(b)))
				}
				v, e := r.arrayValues(values)
				if e != nil {
					t.Fatal(e)
				}
				if c.Typed {
					v, e = r.constructUint8([]LiveValue{v})
					if e != nil {
						t.Fatal(e)
					}
				}
				input = append(input, v)
			}
			result, e := liveInvoke(encrypt, LivePrimitive(Undefined()), input)
			if c.Error != "" {
				var thrown *LiveThrown
				if !errors.As(e, &thrown) {
					t.Fatalf("expected %s, got %v", c.Error, e)
				}
				message, e := r.Coercion.ToString(thrown.Value)
				if e != nil || message != c.Error {
					t.Fatalf("error %q %v; want %q", message, e, c.Error)
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			length, e := result.Object.Get(LivePrimitive(String("length")))
			if e != nil {
				t.Fatal(e)
			}
			actual := []byte{}
			for i := 0; i < int(length.Primitive.Num); i++ {
				v, e := result.Object.Get(LivePrimitive(String(strconv.Itoa(i))))
				if e != nil {
					t.Fatal(e)
				}
				if v.Primitive.Kind != KindNumber || v.Primitive.Num < 0 || v.Primitive.Num > 255 {
					t.Fatal("non-byte output", v)
				}
				actual = append(actual, byte(v.Primitive.Num))
			}
			if !reflect.DeepEqual(actual, c.Result) {
				t.Fatalf("cipher output differs: %x / %x", actual, c.Result)
			}
		})
	}
	if len(fixture.Cases) != 64 {
		t.Fatal("incomplete original vector corpus", len(fixture.Cases))
	}
}
