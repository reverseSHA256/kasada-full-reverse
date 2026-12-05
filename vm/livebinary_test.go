package vm

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func binaryWire(v LiveValue) string {
	if v.Object != nil {
		if liveIsCallable(v) {
			return "function"
		}
		return "object"
	}
	if v.Symbol != nil {
		return "symbol"
	}
	switch v.Primitive.Kind {
	case KindUndefined:
		return "undefined"
	case KindNull:
		return "null"
	case KindNumber:
		if math.IsNaN(v.Primitive.Num) {
			return "number:NaN"
		}
		if v.Primitive.Num == 0 && math.Signbit(v.Primitive.Num) {
			return "number:-0"
		}
	}
	return liveValueType(v) + ":" + toString(v.Primitive)
}
func binaryDescribe(t *testing.T, r *LiveCoreRealm, v LiveValue, subject *LiveUint8Array, buffer *LiveArrayBuffer) any {
	t.Helper()
	if a, ok := v.Object.(*LiveUint8Array); ok {
		values := []int{}
		for _, b := range a.bytes() {
			values = append(values, int(b))
		}
		keys, err := a.OrdinaryOwnKeys()
		if err != nil {
			t.Fatal(err)
		}
		own := []any{}
		for _, k := range keys {
			d, exists, err := a.OwnProperty(k)
			if err != nil || !exists {
				t.Fatal(exists, err)
			}
			own = append(own, map[string]any{"key": binaryWire(k), "value": binaryWire(d.Value), "writable": d.Writable, "enumerable": d.Enumerable, "configurable": d.Configurable})
		}
		proto, err := a.GetPrototypeOf()
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"kind": "Uint8Array", "values": values, "length": a.length, "byte_length": a.length, "byte_offset": a.offset, "buffer_length": len(a.buffer.data), "shares_subject_buffer": a.buffer == subject.buffer, "prototype": proto.Object == r.Uint8ArrayPrototype, "own": own}
	}
	if b, ok := v.Object.(*LiveArrayBuffer); ok {
		values := []int{}
		for _, b := range b.data {
			values = append(values, int(b))
		}
		return map[string]any{"kind": "ArrayBuffer", "values": values, "byte_length": len(b.data), "same_buffer": b == buffer}
	}
	if v.Object != nil && !liveIsCallable(v) {
		keys, err := liveOwnKeys(v.Object)
		if err != nil {
			t.Fatal(err)
		}
		own := []any{}
		for _, k := range keys {
			d, exists, err := liveOwnDescriptor(v.Object, k)
			if err != nil || !exists {
				t.Fatal(exists, err)
			}
			p := map[string]any{"key": binaryWire(k), "enumerable": d.Enumerable, "configurable": d.Configurable}
			if d.Accessor {
				p["get"], p["set"] = binaryWire(d.Getter), binaryWire(d.Setter)
			} else {
				p["value"], p["writable"] = binaryWire(d.Value), d.Writable
			}
			own = append(own, p)
		}
		return map[string]any{"kind": "object", "own": own}
	}
	return binaryWire(v)
}

func executeBinaryFixture(t *testing.T, mode string, plan LiveHandlerPlan) map[string]any {
	t.Helper()
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	if err = r.UseNodeTextEncoderProfile(); err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	undef := LivePrimitive(Undefined())
	object := func() LiveValue {
		o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: o}
	}
	function := func(body func(LiveValue, []LiveValue) (LiveValue, error)) LiveValue {
		f, err := r.NativeFunction("", 0, false, body)
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: f}
	}
	set := func(o LiveValue, k string, v LiveValue) {
		if err := o.Object.Set(str(k), v); err != nil {
			t.Fatal(err)
		}
	}
	get := func(o LiveValue, k string) LiveValue {
		v, err := o.Object.Get(str(k))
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
	access := func(o LiveValue, k string, get LiveValue) {
		ok, err := o.Object.(LiveOwnPropertyObject).DefineOwnProperty(str(k), LiveProperty{Accessor: true, Getter: get, Enumerable: true, Configurable: true})
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	events := []any{}
	convert := func(label string, value float64, throws bool) LiveValue {
		o := object()
		set(o, "valueOf", function(func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, label+":number")
			if throws {
				return LiveValue{}, &LiveThrown{Value: num(53)}
			}
			return num(value), nil
		}))
		set(o, "toString", function(func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, label+":string")
			if throws {
				return LiveValue{}, &LiveThrown{Value: num(53)}
			}
			return str(toString(Number(value))), nil
		}))
		return o
	}
	subjectValue, err := r.constructUint8([]LiveValue{array(num(1), num(2), num(3), num(4))})
	if err != nil {
		t.Fatal(err)
	}
	subject := subjectValue.Object.(*LiveUint8Array)
	buffer := subject.buffer
	var receiver, target, destination LiveValue
	args := []LiveValue{}
	ctor := func(f *LiveFunction, a ...LiveValue) LiveValue {
		return function(func(LiveValue, []LiveValue) (LiveValue, error) { return f.Construct(a) })
	}
	symbol := LiveValue{Symbol: NewLiveSymbol("")}
	ref := get(LiveValue{Object: r.Global}, "Reflect")
	reflected := func(name string, a ...LiveValue) { receiver = ref; target = get(ref, name); args = a }
	switch mode {
	case "push-array", "push-frozen", "push-zero-readonly", "push-partial", "push-max-safe", "push-array-limit":
		destination = array()
		args = []LiveValue{num(7)}
		switch mode {
		case "push-array":
			destination = array(num(9))
			args = []LiveValue{num(7), num(8)}
		case "push-frozen", "push-zero-readonly":
			_, err = liveDefinePropertyUpdate(destination.Object, str("length"), LivePropertyUpdate{HasWritable: true})
			if err != nil {
				t.Fatal(err)
			}
			if mode == "push-zero-readonly" {
				args = nil
			}
		case "push-partial":
			destination = object()
			set(destination, "length", num(0))
			_, err = destination.Object.(LiveOwnPropertyObject).DefineOwnProperty(str("1"), LiveProperty{Value: num(3), Enumerable: true, Configurable: true})
			if err != nil {
				t.Fatal(err)
			}
			args = []LiveValue{num(7), num(8)}
		case "push-max-safe":
			destination = object()
			set(destination, "length", num(9007199254740991))
		case "push-array-limit":
			set(destination, "length", num(4294967295))
		}
		receiver = destination
		target = get(LiveValue{Object: r.ArrayPrototype}, "push")
	case "buffer-empty":
		target = ctor(r.ArrayBuffer)
	case "buffer-length":
		target = ctor(r.ArrayBuffer, num(4))
	case "buffer-fraction":
		target = ctor(r.ArrayBuffer, num(2.9))
	case "buffer-negative":
		target = ctor(r.ArrayBuffer, num(-1))
	case "buffer-nan":
		target = ctor(r.ArrayBuffer, num(math.NaN()))
	case "buffer-convert":
		target = ctor(r.ArrayBuffer, convert("length", 3, false))
	case "buffer-symbol":
		target = ctor(r.ArrayBuffer, symbol)
	case "buffer-call":
		target = LiveValue{Object: r.ArrayBuffer}
		args = []LiveValue{num(4)}
	case "buffer-slice", "buffer-slice-negative":
		target = get(LiveValue{Object: r.ArrayBufferPrototype}, "slice")
		receiver = LiveValue{Object: buffer}
		args = []LiveValue{num(1), num(3)}
		if mode == "buffer-slice-negative" {
			args = []LiveValue{num(-3), num(-1)}
		}
	case "u8-empty":
		target = ctor(r.Uint8Array)
	case "u8-length":
		target = ctor(r.Uint8Array, num(3))
	case "u8-fraction":
		target = ctor(r.Uint8Array, num(2.9))
	case "u8-negative":
		target = ctor(r.Uint8Array, num(-1))
	case "u8-string":
		target = ctor(r.Uint8Array, str("3"))
	case "u8-null":
		target = ctor(r.Uint8Array, LivePrimitive(Null()))
	case "u8-symbol":
		target = ctor(r.Uint8Array, symbol)
	case "u8-list":
		target = ctor(r.Uint8Array, array(num(257), num(-1), num(2.9), num(math.NaN())))
	case "u8-copy":
		target = ctor(r.Uint8Array, subjectValue)
	case "u8-arraylike", "u8-arraylike-mutate", "u8-arraylike-throw":
		target = function(func(LiveValue, []LiveValue) (LiveValue, error) {
			x := object()
			access(x, "length", function(func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "length:get")
				return num(3), nil
			}))
			access(x, "0", function(func(this LiveValue, _ []LiveValue) (LiveValue, error) {
				events = append(events, "get:0")
				if mode == "u8-arraylike-mutate" {
					if _, err := this.Object.(*LiveOrdinaryObject).Delete(str("1")); err != nil {
						return LiveValue{}, err
					}
				}
				return convert("value:0", 257, false), nil
			}))
			set(x, "1", num(-1))
			access(x, "2", function(func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "get:2")
				if mode == "u8-arraylike-throw" {
					return LiveValue{}, &LiveThrown{Value: num(53)}
				}
				return num(2.9), nil
			}))
			return r.Uint8Array.Construct([]LiveValue{x})
		})
	case "u8-buffer":
		target = ctor(r.Uint8Array, LiveValue{Object: buffer})
	case "u8-buffer-offset":
		target = ctor(r.Uint8Array, LiveValue{Object: buffer}, convert("offset", 1, false), convert("length", 2, false))
	case "u8-buffer-invalid":
		target = ctor(r.Uint8Array, LiveValue{Object: buffer}, num(5))
	case "u8-iterator":
		target = function(func(LiveValue, []LiveValue) (LiveValue, error) {
			x := object()
			i := 0
			method := function(func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "iterator")
				it := object()
				set(it, "next", function(func(LiveValue, []LiveValue) (LiveValue, error) {
					events = append(events, fmt.Sprintf("next:%d", i))
					current := i
					i++
					step := object()
					set(step, "done", LivePrimitive(Bool(current >= 2)))
					if current < 2 {
						set(step, "value", convert(fmt.Sprintf("item:%d", current), float64(i), false))
					}
					return step, nil
				}))
				return it, nil
			})
			if err := x.Object.Set(LiveIteratorKey(), method); err != nil {
				return LiveValue{}, err
			}
			return r.Uint8Array.Construct([]LiveValue{x})
		})
	case "u8-call":
		target = LiveValue{Object: r.Uint8Array}
		args = []LiveValue{num(3)}
	case "u8-get":
		reflected("get", subjectValue, str("1"))
	case "u8-get-negative-zero":
		reflected("get", subjectValue, str("-0"))
	case "u8-set-index":
		reflected("set", subjectValue, str("1"), convert("value", -1, false))
	case "u8-set-outside-convert":
		reflected("set", subjectValue, str("9"), convert("value", 19, false))
	case "u8-define", "u8-define-readonly", "u8-define-invalid":
		d := object()
		index := "1"
		if mode == "u8-define-readonly" {
			set(d, "writable", LivePrimitive(Bool(false)))
		} else if mode == "u8-define-invalid" {
			index = "9"
			set(d, "value", convert("value", 19, false))
		} else {
			set(d, "value", num(257))
		}
		reflected("defineProperty", subjectValue, str(index), d)
	case "u8-delete":
		reflected("deleteProperty", subjectValue, str("1"))
	case "u8-extra-key":
		reflected("set", subjectValue, str("1.0"), num(19))
	case "u8-set-receiver":
		destination = object()
		reflected("set", subjectValue, str("1"), num(19), destination)
	case "u8-set-list", "u8-set-overlap", "u8-set-throw", "u8-set-bounds", "u8-set-negative":
		receiver = subjectValue
		target = get(subjectValue, "set")
		switch mode {
		case "u8-set-list":
			args = []LiveValue{array(num(257), num(-1)), num(1)}
		case "u8-set-overlap":
			v, err := r.typedMethod("subarray", subjectValue, []LiveValue{num(0), num(3)})
			if err != nil {
				t.Fatal(err)
			}
			args = []LiveValue{v, num(1)}
		case "u8-set-throw":
			x := object()
			set(x, "length", num(3))
			set(x, "0", num(19))
			access(x, "1", function(func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "source:1")
				return LiveValue{}, &LiveThrown{Value: num(53)}
			}))
			set(x, "2", num(23))
			args = []LiveValue{x}
		case "u8-set-bounds":
			x := object()
			set(x, "length", num(5))
			access(x, "0", function(func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "unexpected:0")
				return num(19), nil
			}))
			args = []LiveValue{x}
		case "u8-set-negative":
			x := object()
			access(x, "length", function(func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "unexpected:length")
				return num(1), nil
			}))
			args = []LiveValue{x, num(-1)}
		}
	case "u8-set-source-own-length":
		source, err := r.constructUint8([]LiveValue{array(num(19), num(23))})
		if err != nil {
			t.Fatal(err)
		}
		access(source, "length", function(func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, "unexpected:length")
			return num(9), nil
		}))
		receiver = subjectValue
		target = get(subjectValue, "set")
		args = []LiveValue{source}
	case "u8-set-infinity":
		source := object()
		access(source, "length", function(func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, "source:length")
			return num(0), nil
		}))
		receiver = subjectValue
		target = get(subjectValue, "set")
		args = []LiveValue{source, num(math.Inf(1))}
	case "u8-species-slice-alias":
		constructor := object()
		species, err := r.NativeFunction("", 1, true, func(LiveValue, []LiveValue) (LiveValue, error) { return undef, nil })
		if err != nil {
			t.Fatal(err)
		}
		species.construct = func(a []LiveValue) (LiveValue, error) {
			events = append(events, "species:"+toString(a[0].Primitive))
			return r.constructUint8([]LiveValue{{Object: buffer}, num(1), a[0]})
		}
		if err = constructor.Object.Set(LiveSpeciesKey(), LiveValue{Object: species}); err != nil {
			t.Fatal(err)
		}
		set(subjectValue, "constructor", constructor)
		receiver = subjectValue
		target = get(subjectValue, "slice")
		args = []LiveValue{num(0), num(3)}
	case "u8-array-iteration":
		target = function(func(LiveValue, []LiveValue) (LiveValue, error) {
			input := array(num(1), num(2), num(3))
			access(input, "0", function(func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "array:0")
				ok, err := liveDefinePropertyUpdate(input.Object, str("length"), LivePropertyUpdate{HasValue: true, Property: LiveProperty{Value: num(2)}})
				if err != nil {
					return LiveValue{}, err
				}
				if !ok {
					return LiveValue{}, fmt.Errorf("fixture pop failed")
				}
				return convert("array:value", 257, false), nil
			}))
			return r.constructUint8([]LiveValue{input})
		})
	case "u8-subarray", "u8-subarray-negative", "u8-slice", "u8-fill":
		name := strings.TrimPrefix(mode, "u8-")
		if name == "subarray-negative" {
			name = "subarray"
		}
		receiver = subjectValue
		target = get(subjectValue, name)
		args = []LiveValue{num(1), num(3)}
		if mode == "u8-subarray-negative" {
			args = []LiveValue{num(-2)}
		}
		if mode == "u8-fill" {
			args = []LiveValue{convert("value", 257, false), num(1), num(3)}
		}
	case "u8-length-receiver", "buffer-length-receiver":
		owner, key := r.TypedArrayPrototype, "length"
		if mode == "buffer-length-receiver" {
			owner, key = r.ArrayBufferPrototype, "byteLength"
		}
		d, exists, err := owner.OwnProperty(str(key))
		if err != nil || !exists {
			t.Fatal(exists, err)
		}
		target = d.Getter
		receiver = object()
	default:
		encoder, err := r.TextEncoder.Construct(nil)
		if err != nil {
			t.Fatal(err)
		}
		receiver = encoder
		target = get(encoder, "encode")
		args = []LiveValue{str("A")}
		switch mode {
		case "encoder-empty":
			args = nil
		case "encoder-undefined":
			args = []LiveValue{undef}
		case "encoder-null":
			args = []LiveValue{LivePrimitive(Null())}
		case "encoder-number":
			args = []LiveValue{num(137)}
		case "encoder-symbol":
			args = []LiveValue{symbol}
		case "encoder-ascii":
			args = []LiveValue{str("A\x00Z")}
		case "encoder-bmp":
			args = []LiveValue{str("é€\ufeff")}
		case "encoder-astral":
			args = []LiveValue{str(UTF16String([]uint16{0xd83d, 0xde00}))}
		case "encoder-high":
			args = []LiveValue{str(UTF16String([]uint16{0xd800}))}
		case "encoder-low":
			args = []LiveValue{str(UTF16String([]uint16{0xdc00}))}
		case "encoder-high-high-low":
			args = []LiveValue{str(UTF16String([]uint16{0xd800, 0xd83d, 0xde00}))}
		case "encoder-convert":
			args = []LiveValue{convert("input", 137, false)}
		case "encoder-convert-throw":
			args = []LiveValue{convert("input", 137, true)}
		case "encoder-receiver":
			receiver = object()
			args = []LiveValue{convert("unexpected", 137, false)}
		case "encoder-encoding":
			d, _, err := r.TextEncoderPrototype.OwnProperty(str("encoding"))
			if err != nil {
				t.Fatal(err)
			}
			target = d.Getter
			args = nil
		case "encoder-shape":
			target = function(func(LiveValue, []LiveValue) (LiveValue, error) { return LiveValue{Object: r.TextEncoderPrototype}, nil })
			args = nil
		default:
			target = get(encoder, "encodeInto")
			destination, err = r.Uint8Array.Construct([]LiveValue{num(6)})
			if err != nil {
				t.Fatal(err)
			}
			args = []LiveValue{str("A"), destination}
			sized := func(n float64) {
				destination, err = r.Uint8Array.Construct([]LiveValue{num(n)})
				if err != nil {
					t.Fatal(err)
				}
				args[1] = destination
			}
			switch mode {
			case "into-empty":
				args[0] = str("")
			case "into-ascii":
				args[0] = str("ABC")
			case "into-zero":
				sized(0)
			case "into-astral-short":
				sized(3)
				args[0] = str(UTF16String([]uint16{0xd83d, 0xde00}))
			case "into-astral-fit":
				sized(4)
				args[0] = str(UTF16String([]uint16{0xd83d, 0xde00}))
			case "into-prefix":
				sized(4)
				args[0] = str(UTF16String([]uint16{'A', 0xd83d, 0xde00}))
			case "into-surrogate":
				args[0] = str(UTF16String([]uint16{0xd800, 'A'}))
			case "into-number":
				args[0] = num(137)
			case "into-undefined":
				args[0] = undef
			case "into-destination-array":
				destination = array(num(0), num(0), num(0))
				args[1] = destination
			case "into-destination-u16":
				destination = object()
				for i := 0; i < 3; i++ {
					set(destination, strconv.Itoa(i), num(0))
				}
				args[1] = destination
			case "into-source-convert":
				args[0] = convert("input", 137, false)
			case "into-source-throw":
				args[0] = convert("input", 137, true)
			case "into-subarray":
				destination, err = r.typedMethod("subarray", subjectValue, []LiveValue{num(1), num(3)})
				if err != nil {
					t.Fatal(err)
				}
				args = []LiveValue{str("Z"), destination}
			case "into-receiver":
				receiver = object()
				args[0] = convert("unexpected", 137, false)
			case "into-missing":
				args = nil
				destination = undef
			default:
				t.Fatal("unknown binary probe", mode)
			}
		}
	}
	input := []LiveValue{receiver, target, array(args...)}
	state := &LiveControlState{Frame: &LiveControlFrame{Result: str("old")}}
	h := r.HandlerIO()
	h.Calls = &LiveCallRuntime{MetadataKey: str("metadata")}
	cursor := 0
	h.Read = func(string) (LiveValue, error) {
		events = append(events, "read:value")
		if cursor >= len(input) {
			return LiveValue{}, fmt.Errorf("fixture-underflow")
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
		if mode == "u8-subarray" || mode == "u8-subarray-negative" || mode == "u8-slice" {
			runErr = returned.Object.Set(str("0"), num(99))
		}
	}
	errorText := ""
	if runErr != nil {
		var thrown *LiveThrown
		if !errors.As(runErr, &thrown) {
			errorText = "go-error:" + runErr.Error()
		} else if _, ok := thrown.Value.Object.(*LiveErrorObject); ok {
			errorText = "error:" + get(thrown.Value, "name").Primitive.Str
		} else {
			errorText = binaryWire(thrown.Value)
		}
	}
	return map[string]any{"opcode": 167, "mode": mode, "available": true, "events": events, "consumed": cursor, "error": errorText, "result": binaryDescribe(t, r, returned, subject, buffer), "subject": binaryDescribe(t, r, subjectValue, subject, buffer), "destination": binaryDescribe(t, r, destination, subject, buffer)}
}

func TestLiveBinaryMatchesOriginalHandlers(t *testing.T) {
	b, err := os.ReadFile("testdata/livebinary-original.json")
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
			t.Fatal("unsupported binary reference handler")
		}
		for _, expected := range handler.Cases {
			count++
			mode := expected["mode"].(string)
			t.Run(mode, func(t *testing.T) {
				actual := executeBinaryFixture(t, mode, plan)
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
	if count != 90 {
		t.Fatal("incomplete binary reference fixture", count)
	}
}
