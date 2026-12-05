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

func executeCoreFixture(t *testing.T, op int, mode string, plan LiveHandlerPlan) map[string]any {
	t.Helper()
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	number := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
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
	wire := func(v LiveValue) string {
		if v.Symbol != nil {
			return "symbol"
		}
		if v.Object != nil {
			return "object:[object Object]"
		}
		if v.Primitive.Kind == KindUndefined {
			return "undefined"
		}
		if v.Primitive.Kind == KindNull {
			return "null"
		}
		return liveValueType(v) + ":" + toString(v.Primitive)
	}
	errorWire := func(err error) string {
		if err == nil {
			return ""
		}
		var thrown *LiveThrown
		if !errors.As(err, &thrown) {
			return "go-error:" + err.Error()
		}
		if _, ok := thrown.Value.Object.(*LiveErrorObject); ok {
			name, e := thrown.Value.Object.Get(str("name"))
			if e != nil {
				t.Fatal(e)
			}
			return "error:" + name.Primitive.Str
		}
		return wire(thrown.Value)
	}
	events := []string{}
	consumed := 0
	h := r.HandlerIO()
	h.Calls = &LiveCallRuntime{MetadataKey: str("metadata")}
	if strings.HasPrefix(mode, "slice-") || strings.HasPrefix(mode, "concat-") || strings.HasPrefix(mode, "splice-") {
		return executeCoreSliceFixture(t, r, mode, plan)
	}
	if op == 167 {
		receiver := LiveValue{Object: object()}
		seen := LivePrimitive(Undefined())
		captured := []LiveValue{}
		invoked := false
		target := function("", func(this LiveValue, args []LiveValue) (LiveValue, error) {
			events = append(events, "invoke")
			invoked = true
			if mode == "callee-throws" {
				return LiveValue{}, &LiveThrown{Value: number(53)}
			}
			seen = this
			captured = args
			return number(73), nil
		})
		list, err := r.newArray([]LiveValue{number(7), number(9)})
		if err != nil {
			t.Fatal(err)
		}
		plain := func(length LiveValue) LiveValue {
			o := object()
			set(o, "length", length)
			set(o, "0", number(7))
			set(o, "1", number(9))
			set(o, "2", number(11))
			return LiveValue{Object: o}
		}
		getter := func(o LiveObject, key string, body func() (LiveValue, error)) {
			f := function("get "+key, func(LiveValue, []LiveValue) (LiveValue, error) { return body() })
			success, err := o.(LiveOwnPropertyObject).DefineOwnProperty(str(key), LiveProperty{Accessor: true, Getter: f, Enumerable: true, Configurable: true})
			if err != nil || !success {
				t.Fatal("getter fixture definition failed", err)
			}
		}
		switch mode {
		case "null":
			list = LivePrimitive(Null())
		case "undefined":
			list = LivePrimitive(Undefined())
		case "sparse":
			a, e := NewLiveArray(LiveValue{Object: r.ArrayPrototype}, r.Coercion, 3)
			if e != nil {
				t.Fatal(e)
			}
			set(a, "1", number(9))
			list = LiveValue{Object: a}
		case "arraylike":
			list = plain(number(2))
		case "fractional":
			list = plain(number(2.9))
		case "negative":
			list = plain(number(-3))
		case "nan":
			list = plain(number(math.NaN()))
		case "length-object", "length-fallback":
			length := object()
			set(length, "valueOf", function("valueOf", func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "length:valueOf")
				if mode == "length-fallback" {
					return LiveValue{Object: object()}, nil
				}
				return str("3"), nil
			}))
			if mode == "length-fallback" {
				set(length, "toString", function("toString", func(LiveValue, []LiveValue) (LiveValue, error) {
					events = append(events, "length:toString")
					return str("1"), nil
				}))
			}
			list = plain(LiveValue{Object: length})
		case "length-symbol":
			list = plain(LiveValue{Symbol: NewLiveSymbol("length")})
		case "primitive":
			list = number(7)
		case "length-throws":
			o := object()
			getter(o, "length", func() (LiveValue, error) {
				events = append(events, "length:get")
				return LiveValue{}, &LiveThrown{Value: number(53)}
			})
			list = LiveValue{Object: o}
		case "element-throws":
			o := object()
			set(o, "length", number(3))
			getter(o, "0", func() (LiveValue, error) { events = append(events, "element:0"); return number(7), nil })
			getter(o, "1", func() (LiveValue, error) {
				events = append(events, "element:1")
				return LiveValue{}, &LiveThrown{Value: number(53)}
			})
			list = LiveValue{Object: o}
		case "mutation":
			o := object()
			set(o, "1", number(9))
			set(o, "2", number(0))
			getter(o, "length", func() (LiveValue, error) { events = append(events, "length:get"); return number(3), nil })
			getter(o, "0", func() (LiveValue, error) {
				events = append(events, "element:0")
				if _, err := o.Delete(str("1")); err != nil {
					return LiveValue{}, err
				}
				if err := o.Set(str("2"), number(11)); err != nil {
					return LiveValue{}, err
				}
				return number(7), nil
			})
			list = LiveValue{Object: o}
		case "receiver-null":
			receiver = LivePrimitive(Null())
		case "receiver-number":
			receiver = number(7)
		}
		input := []LiveValue{receiver, target, list}
		h.Read = func(string) (LiveValue, error) {
			events = append(events, "read:value")
			v := input[consumed]
			consumed++
			return v, nil
		}
		h.Store = func(LiveValue) error { return fmt.Errorf("unexpected destination") }
		state := &LiveControlState{Frame: &LiveControlFrame{PC: number(1), Scope: &LiveScope{}, Result: str("old")}}
		_, err = plan.Execute(h, state, [4]LiveValue{})
		returned := LivePrimitive(Undefined())
		if err == nil {
			returned = state.Frame.Result
		}
		args := []string{}
		for _, v := range captured {
			args = append(args, wire(v))
		}
		same, e := liveStrictEqual(receiver, seen)
		if e != nil {
			t.Fatal(e)
		}
		return map[string]any{"opcode": op, "mode": mode, "events": events, "consumed": consumed, "result": wire(returned), "error": errorWire(err), "args": args, "receiver": same && invoked}
	}
	value := number(3)
	switch mode {
	case "zero":
		value = number(0)
	case "string":
		value = str("3")
	case "boolean":
		value = LivePrimitive(Bool(true))
	case "null":
		value = LivePrimitive(Null())
	case "undefined":
		value = LivePrimitive(Undefined())
	case "symbol":
		value = LiveValue{Symbol: NewLiveSymbol("element")}
	case "nan":
		value = number(math.NaN())
	case "infinity":
		value = number(math.Inf(1))
	case "fractional":
		value = number(2.5)
	case "negative":
		value = number(-1)
	}
	var array *LiveArray
	h.Read = func(string) (LiveValue, error) { events = append(events, "read:value"); consumed++; return value, nil }
	h.Store = func(v LiveValue) error { events = append(events, "store"); array = v.Object.(*LiveArray); return nil }
	_, err = plan.Execute(h, nil, [4]LiveValue{})
	var length any
	keys, values := []string{}, []string{}
	if array != nil {
		n, e := array.Get(str("length"))
		if e != nil {
			t.Fatal(e)
		}
		length = n.Primitive.Num
		own, e := array.OrdinaryOwnKeys()
		if e != nil {
			t.Fatal(e)
		}
		for _, key := range own {
			p, present, e := array.OwnProperty(key)
			if e != nil {
				t.Fatal(e)
			}
			if present && p.Enumerable {
				keys = append(keys, key.Primitive.Str)
				values = append(values, wire(p.Value))
			}
		}
	}
	return map[string]any{"opcode": op, "mode": mode, "events": events, "consumed": consumed, "error": errorWire(err), "length": length, "keys": keys, "values": values}
}

func TestLiveCoreRealmMatchesOriginalHandlers(t *testing.T) {
	b, err := os.ReadFile("testdata/livecore-original.json")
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
			t.Fatal("unsupported core fixture source")
		}
		for _, expected := range handler.Cases {
			count++
			mode := expected["mode"].(string)
			t.Run(fmt.Sprintf("%d/%s", handler.Opcode, mode), func(t *testing.T) {
				actual := executeCoreFixture(t, handler.Opcode, mode, plan)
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
	if count != 63 {
		t.Fatal("incomplete core fixture")
	}
}

func executeCoreSliceFixture(t *testing.T, r *LiveCoreRealm, mode string, plan LiveHandlerPlan) map[string]any {
	t.Helper()
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	number := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	events := []string{}
	consumed := 0
	object := func(proto LiveValue) *LiveOrdinaryObject {
		o, err := NewLiveOrdinaryObject(proto, r.Coercion)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	set := func(o LiveObject, k string, v LiveValue) {
		if err := o.Set(str(k), v); err != nil {
			t.Fatal(err)
		}
	}
	function := func(name string, constructor bool, body func(LiveValue, []LiveValue) (LiveValue, error)) LiveValue {
		f, err := r.NativeFunction(name, 0, constructor, body)
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: f}
	}
	getter := func(o LiveObject, k string, body func() (LiveValue, error)) {
		f := function("get "+k, false, func(LiveValue, []LiveValue) (LiveValue, error) { return body() })
		ok, err := o.(LiveOwnPropertyObject).DefineOwnProperty(str(k), LiveProperty{Accessor: true, Getter: f, Enumerable: true, Configurable: true})
		if err != nil || !ok {
			t.Fatal("slice fixture getter", err)
		}
	}
	receiver, err := r.newArray([]LiveValue{number(7), number(9), number(11)})
	if err != nil {
		t.Fatal(err)
	}
	args := []LiveValue{}
	switch mode {
	case "slice-basic":
		args = []LiveValue{number(1), number(3)}
	case "slice-negative":
		args = []LiveValue{number(-2), number(-1)}
	case "slice-fractional":
		args = []LiveValue{number(0.9), number(2.9)}
	case "slice-empty":
		args = []LiveValue{number(3), number(1)}
	case "slice-hole":
		if _, err = receiver.Object.(LiveDeletable).Delete(str("1")); err != nil {
			t.Fatal(err)
		}
	case "slice-generic", "slice-inherited":
		proto := LiveValue{Object: r.ObjectPrototype}
		if mode == "slice-inherited" {
			p := object(proto)
			set(p, "1", number(9))
			proto = LiveValue{Object: p}
		}
		o := object(proto)
		set(o, "0", number(7))
		set(o, "2", number(11))
		set(o, "length", number(3))
		receiver = LiveValue{Object: o}
	case "slice-getter", "slice-delete":
		getter(receiver.Object, "0", func() (LiveValue, error) {
			events = append(events, "element:0")
			if mode == "slice-delete" {
				if _, err := receiver.Object.(LiveDeletable).Delete(str("1")); err != nil {
					return LiveValue{}, err
				}
			}
			return number(7), nil
		})
	case "slice-length-object":
		length := object(LiveValue{Object: r.ObjectPrototype})
		set(length, "valueOf", function("valueOf", false, func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, "length:valueOf")
			return number(1), nil
		}))
		o := object(LiveValue{Object: r.ObjectPrototype})
		set(o, "0", number(7))
		set(o, "length", LiveValue{Object: length})
		receiver = LiveValue{Object: o}
	case "slice-start-object":
		start := object(LiveValue{Object: r.ObjectPrototype})
		set(start, "valueOf", function("valueOf", false, func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, "start:valueOf")
			return number(1), nil
		}))
		args = []LiveValue{{Object: start}}
	case "slice-species":
		constructor := object(LiveValue{Object: r.ObjectPrototype})
		species := function("", true, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			events = append(events, "species:"+toString(args[0].Primitive))
			return LiveValue{Object: object(LiveValue{Object: r.ObjectPrototype})}, nil
		})
		if err = constructor.Set(LiveSpeciesKey(), species); err != nil {
			t.Fatal(err)
		}
		set(receiver.Object, "constructor", LiveValue{Object: constructor})
	case "slice-constructor-primitive":
		set(receiver.Object, "constructor", number(7))
	case "slice-constructor-throws":
		getter(receiver.Object, "constructor", func() (LiveValue, error) {
			events = append(events, "constructor:get")
			return LiveValue{}, &LiveThrown{Value: number(53)}
		})
	case "concat-basic":
		extra, err := r.newArray([]LiveValue{number(13), number(15)})
		if err != nil {
			t.Fatal(err)
		}
		args = []LiveValue{extra, number(17)}
	case "concat-holes":
		if _, err := receiver.Object.(LiveDeletable).Delete(str("1")); err != nil {
			t.Fatal(err)
		}
		extra, err := NewLiveArray(LiveValue{Object: r.ArrayPrototype}, r.Coercion, 2)
		if err != nil {
			t.Fatal(err)
		}
		set(extra, "1", number(15))
		args = []LiveValue{{Object: extra}}
	case "concat-spreadable", "concat-length-object", "concat-overflow":
		extra := object(LiveValue{Object: r.ObjectPrototype})
		length := number(2)
		if mode == "concat-length-object" {
			o := object(LiveValue{Object: r.ObjectPrototype})
			set(o, "valueOf", function("valueOf", false, func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "length:valueOf")
				return number(1), nil
			}))
			length = LiveValue{Object: o}
		} else if mode == "concat-overflow" {
			length = number(9007199254740991)
		}
		set(extra, "length", length)
		set(extra, "0", number(13))
		if err := extra.Set(LiveConcatSpreadableKey(), LivePrimitive(Bool(true))); err != nil {
			t.Fatal(err)
		}
		args = []LiveValue{{Object: extra}}
	case "concat-spread-throws":
		extra := object(LiveValue{Object: r.ObjectPrototype})
		f := function("get [Symbol.isConcatSpreadable]", false, func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, "spread:get")
			return LiveValue{}, &LiveThrown{Value: number(53)}
		})
		if ok, err := extra.DefineOwnProperty(LiveConcatSpreadableKey(), LiveProperty{Accessor: true, Getter: f, Enumerable: true, Configurable: true}); err != nil || !ok {
			t.Fatal("concat getter fixture", err)
		}
		args = []LiveValue{{Object: extra}}
	case "concat-delete":
		extra, err := r.newArray([]LiveValue{number(13), number(15)})
		if err != nil {
			t.Fatal(err)
		}
		getter(extra.Object, "0", func() (LiveValue, error) {
			events = append(events, "element:0")
			if _, err := extra.Object.(LiveDeletable).Delete(str("1")); err != nil {
				return LiveValue{}, err
			}
			return number(13), nil
		})
		args = []LiveValue{extra}
	case "concat-species":
		constructor := object(LiveValue{Object: r.ObjectPrototype})
		species := function("", true, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			events = append(events, "species:"+toString(args[0].Primitive))
			return LiveValue{Object: object(LiveValue{Object: r.ObjectPrototype})}, nil
		})
		if err := constructor.Set(LiveSpeciesKey(), species); err != nil {
			t.Fatal(err)
		}
		set(receiver.Object, "constructor", LiveValue{Object: constructor})
		extra, err := r.newArray(nil)
		if err != nil {
			t.Fatal(err)
		}
		set(extra.Object, "0", number(13))
		args = []LiveValue{extra}
	case "splice-replace":
		args = []LiveValue{number(1), number(1), number(13), number(15)}
	case "splice-remove":
		args = []LiveValue{number(0), number(2)}
	case "splice-negative":
		args = []LiveValue{number(-2), number(1)}
	case "splice-no-args":
	case "splice-one-arg":
		args = []LiveValue{number(1)}
	case "splice-insert":
		args = []LiveValue{number(1), number(0), number(13)}
	case "splice-holes":
		if _, err := receiver.Object.(LiveDeletable).Delete(str("1")); err != nil {
			t.Fatal(err)
		}
		args = []LiveValue{number(0), number(2)}
	case "splice-generic":
		o := object(LiveValue{Object: r.ObjectPrototype})
		set(o, "0", number(7))
		set(o, "2", number(11))
		set(o, "length", number(3))
		receiver = LiveValue{Object: o}
		args = []LiveValue{number(1), number(1), number(13)}
	case "splice-delete":
		getter(receiver.Object, "0", func() (LiveValue, error) {
			events = append(events, "element:0")
			if _, err := receiver.Object.(LiveDeletable).Delete(str("1")); err != nil {
				return LiveValue{}, err
			}
			return number(7), nil
		})
		args = []LiveValue{number(0), number(2)}
	case "splice-readonly-length", "splice-nonconfig":
		owner := receiver.Object.(LiveOwnPropertyObject)
		key := "length"
		if mode == "splice-nonconfig" {
			key = "2"
		}
		p, _, err := owner.OwnProperty(str(key))
		if err != nil {
			t.Fatal(err)
		}
		if mode == "splice-nonconfig" {
			p.Configurable = false
			args = []LiveValue{number(1), number(2)}
		} else {
			p.Writable = false
			args = []LiveValue{number(1), number(1)}
		}
		if ok, err := owner.DefineOwnProperty(str(key), p); err != nil || !ok {
			t.Fatal("splice descriptor fixture", err)
		}
	case "splice-count-object":
		count := object(LiveValue{Object: r.ObjectPrototype})
		set(count, "valueOf", function("valueOf", false, func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, "count:valueOf")
			return number(1), nil
		}))
		args = []LiveValue{number(1), {Object: count}}
	}
	list, err := r.newArray(nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, value := range args {
		set(list.Object, fmt.Sprint(i), value)
	}
	method := "slice"
	if strings.HasPrefix(mode, "concat-") {
		method = "concat"
	} else if strings.HasPrefix(mode, "splice-") {
		method = "splice"
	}
	target, err := r.ArrayPrototype.Get(str(method))
	if err != nil {
		t.Fatal(err)
	}
	input := []LiveValue{receiver, target, list}
	h := r.HandlerIO()
	h.Calls = &LiveCallRuntime{MetadataKey: str("metadata")}
	h.Read = func(string) (LiveValue, error) {
		events = append(events, "read:value")
		v := input[consumed]
		consumed++
		return v, nil
	}
	h.Store = func(LiveValue) error { return fmt.Errorf("unexpected destination") }
	state := &LiveControlState{Frame: &LiveControlFrame{PC: number(1), Scope: &LiveScope{}, Result: str("old")}}
	_, runErr := plan.Execute(h, state, [4]LiveValue{})
	errorText := ""
	var result any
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
			errorText = "number:" + toString(thrown.Value.Primitive)
		}
	} else {
		value := state.Frame.Result
		_, isArray := value.Object.(*LiveArray)
		length, err := value.Object.Get(str("length"))
		if err != nil {
			t.Fatal(err)
		}
		own := value.Object.(LiveOrdinaryEnumerable)
		keys, err := own.OrdinaryOwnKeys()
		if err != nil {
			t.Fatal(err)
		}
		names, values := []string{}, []string{}
		for _, key := range keys {
			present, enumerable, err := own.OrdinaryOwnEnumerable(key)
			if err != nil {
				t.Fatal(err)
			}
			if present && enumerable {
				v, err := value.Object.Get(key)
				if err != nil {
					t.Fatal(err)
				}
				names = append(names, key.Primitive.Str)
				values = append(values, liveValueType(v)+":"+toString(v.Primitive))
			}
		}
		result = map[string]any{"array": isArray, "length": length.Primitive.Num, "keys": names, "values": values}
	}
	response := map[string]any{"opcode": 167, "mode": mode, "events": events, "consumed": consumed, "result": result, "error": errorText}
	if strings.HasPrefix(mode, "splice-") {
		own := receiver.Object.(LiveOrdinaryEnumerable)
		keys, err := own.OrdinaryOwnKeys()
		if err != nil {
			t.Fatal(err)
		}
		names, values := []string{}, []string{}
		for _, key := range keys {
			p, present, err := receiver.Object.(LiveOwnPropertyObject).OwnProperty(key)
			if err != nil {
				t.Fatal(err)
			}
			if present && p.Enumerable {
				names = append(names, key.Primitive.Str)
				value := "accessor"
				if !p.Accessor {
					value = liveValueType(p.Value) + ":" + toString(p.Value.Primitive)
				}
				values = append(values, value)
			}
		}
		length, err := receiver.Object.Get(str("length"))
		if err != nil {
			t.Fatal(err)
		}
		response["subject"] = map[string]any{"length": length.Primitive.Num, "keys": names, "values": values}
	}
	return response
}
