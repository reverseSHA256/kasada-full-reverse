package vm

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"
)

func executeJoinFixture(t *testing.T, mode string, plan LiveHandlerPlan) map[string]any {
	t.Helper()
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	number := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	undef := LivePrimitive(Undefined())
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
	accessor := func(o LiveValue, key string, body func(LiveValue, []LiveValue) (LiveValue, error)) {
		_, err := o.Object.(LiveOwnPropertyObject).DefineOwnProperty(str(key), LiveProperty{Accessor: true, Getter: function("get "+key, body), Configurable: true})
		if err != nil {
			t.Fatal(err)
		}
	}
	events := []string{}
	conversion := func(label string, value LiveValue) LiveValue {
		o := object()
		set(o, LiveToPrimitiveKey(), function("[Symbol.toPrimitive]", func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			events = append(events, label+":"+args[0].Primitive.Str)
			return value, nil
		}))
		return o
	}
	receiver := array(str("a"), LivePrimitive(Null()), undef, number(3))
	target := get(LiveValue{Object: r.ArrayPrototype}, "join")
	args := []LiveValue{str("|")}
	switch mode {
	case "join-basic":
	case "join-default":
		args = nil
	case "join-holes-inherited":
		receiver, err = r.newArray([]LiveValue{number(4)})
		if err != nil {
			t.Fatal(err)
		}
		set(receiver, str("1"), str("x"))
		p, err := NewLiveOrdinaryObject(LiveValue{Object: r.ArrayPrototype}, r.Coercion)
		if err != nil {
			t.Fatal(err)
		}
		if err = p.Set(str("2"), str("P")); err != nil {
			t.Fatal(err)
		}
		if _, err = receiver.Object.(*LiveArray).SetPrototypeOf(LiveValue{Object: p}); err != nil {
			t.Fatal(err)
		}
	case "join-primitive":
		receiver = str("😀")
		args = []LiveValue{str("-")}
	case "join-null":
		receiver = LivePrimitive(Null())
	case "join-null-order":
		receiver = LivePrimitive(Null())
		args = []LiveValue{conversion("separator", str("|"))}
	case "join-separator-symbol-empty":
		receiver = array()
		args = []LiveValue{{Symbol: NewLiveSymbol("separator")}}
	case "join-element-symbol":
		receiver = array(str("a"), LiveValue{Symbol: NewLiveSymbol("element")}, str("b"))
	case "join-length-order":
		receiver = object()
		accessor(receiver, "length", func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, "length:get")
			return conversion("length", number(2)), nil
		})
		for _, i := range []string{"0", "1"} {
			index := i
			accessor(receiver, index, func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "index:"+index)
				if index == "0" {
					return str("a"), nil
				}
				return str("b"), nil
			})
		}
		args = []LiveValue{conversion("separator", str("|"))}
	case "join-separator-mutation":
		receiver = array(str("a"), str("b"), str("c"))
		separator := object()
		set(separator, LiveToPrimitiveKey(), function("[Symbol.toPrimitive]", func(_ LiveValue, a []LiveValue) (LiveValue, error) {
			events = append(events, "separator:"+a[0].Primitive.Str)
			set(receiver, str("length"), number(5))
			if _, err := receiver.Object.(LiveDeletable).Delete(str("1")); err != nil {
				t.Fatal(err)
			}
			set(receiver, str("2"), str("z"))
			set(receiver, str("3"), str("ignored"))
			return str("|"), nil
		}))
		args = []LiveValue{separator}
	case "join-getter-mutation":
		receiver = array(str("a"), str("b"), str("c"))
		accessor(receiver, "0", func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, "index:0")
			if _, err := receiver.Object.(LiveDeletable).Delete(str("1")); err != nil {
				t.Fatal(err)
			}
			set(receiver, str("2"), str("z"))
			return str("a"), nil
		})
	case "join-cycle":
		receiver = array(str("a"))
		set(receiver, str("1"), receiver)
		set(receiver, str("2"), str("b"))
	case "toString-basic":
		target = get(LiveValue{Object: r.ArrayPrototype}, "toString")
		args = nil
	case "toString-custom-join":
		target = get(LiveValue{Object: r.ArrayPrototype}, "toString")
		receiver = object()
		set(receiver, str("join"), function("join", func(this LiveValue, a []LiveValue) (LiveValue, error) {
			events = append(events, fmt.Sprintf("join:%t:%d", this.Object == receiver.Object, len(a)))
			return number(73), nil
		}))
		args = nil
	case "toString-invalid-join":
		target = get(LiveValue{Object: r.ArrayPrototype}, "toString")
		receiver = object()
		set(receiver, str("join"), number(7))
		args = nil
	case "toString-null":
		target = get(LiveValue{Object: r.ArrayPrototype}, "toString")
		receiver = LivePrimitive(Null())
		args = nil
	case "join-throw-element":
		throw := object()
		set(throw, LiveToPrimitiveKey(), function("[Symbol.toPrimitive]", func(_ LiveValue, a []LiveValue) (LiveValue, error) {
			events = append(events, "throw:"+a[0].Primitive.Str)
			return LiveValue{}, &LiveThrown{Value: number(53)}
		}))
		receiver = array(conversion("element", str("a")), throw, conversion("unexpected", str("b")))
	default:
		t.Fatal("unknown join case", mode)
	}
	list := array(args...)
	input := []LiveValue{receiver, target, list}
	cursor := 0
	h := r.HandlerIO()
	h.Calls = &LiveCallRuntime{MetadataKey: str("metadata")}
	h.Read = func(string) (LiveValue, error) {
		events = append(events, "read:value")
		if cursor >= len(input) {
			return LiveValue{}, fmt.Errorf("join fixture underflow")
		}
		v := input[cursor]
		cursor++
		return v, nil
	}
	h.Store = func(LiveValue) error { return fmt.Errorf("unexpected destination") }
	state := &LiveControlState{Frame: &LiveControlFrame{PC: number(1), Scope: &LiveScope{}, Result: str("old")}}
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
	return map[string]any{"opcode": 167, "mode": mode, "events": events, "consumed": cursor, "result": regexpWire(returned), "error": errorText}
}

func TestLiveJoinMatchesOriginalHandlers(t *testing.T) {
	b, err := os.ReadFile("testdata/livejoin-original.json")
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
			t.Fatal("unsupported join handler")
		}
		for _, expected := range handler.Cases {
			count++
			mode := expected["mode"].(string)
			t.Run(mode, func(t *testing.T) {
				actual := executeJoinFixture(t, mode, plan)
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
	if count != 17 {
		t.Fatal("incomplete join fixture", count)
	}
}
