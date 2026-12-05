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

// This is an explicit observable host for the original Proxy ordering probe;
// it does not turn the production realm into a general JavaScript Proxy engine.
type bindProbeTarget struct {
	target *LiveFunction
	events *[]any
}

func (p *bindProbeTarget) Get(k LiveValue) (LiveValue, error) {
	*p.events = append(*p.events, "get:"+k.Primitive.Str)
	return p.target.Get(k)
}
func (p *bindProbeTarget) Set(k, v LiveValue) error      { return p.target.Set(k, v) }
func (p *bindProbeTarget) Has(k LiveValue) (bool, error) { return p.target.Has(k) }
func (p *bindProbeTarget) GetPrototypeOf() (LiveValue, error) {
	*p.events = append(*p.events, "proto:get")
	return p.target.GetPrototypeOf()
}
func (p *bindProbeTarget) OwnProperty(k LiveValue) (LiveProperty, bool, error) {
	*p.events = append(*p.events, "own:"+k.Primitive.Str)
	return p.target.OwnProperty(k)
}
func (p *bindProbeTarget) Call(this LiveValue, args []LiveValue) (LiveValue, error) {
	return p.target.Call(this, args)
}
func (p *bindProbeTarget) Construct(args []LiveValue) (LiveValue, error) {
	return p.target.Construct(args)
}
func (p *bindProbeTarget) IsCallable() bool    { return true }
func (p *bindProbeTarget) IsConstructor() bool { return p.target.IsConstructor() }

func bindProps(t *testing.T, object LiveObject) []any {
	t.Helper()
	keys, err := object.(LiveOrdinaryEnumerable).OrdinaryOwnKeys()
	if err != nil {
		t.Fatal(err)
	}
	result := []any{}
	for _, key := range keys {
		d, present, err := object.(LiveOwnPropertyObject).OwnProperty(key)
		if err != nil || !present {
			t.Fatal("missing descriptor", err)
		}
		p := map[string]any{"key": jsonWire(key), "enumerable": d.Enumerable, "configurable": d.Configurable}
		if d.Accessor {
			p["accessor"] = true
		} else {
			p["writable"] = d.Writable
			p["value"] = jsonWire(d.Value)
		}
		result = append(result, p)
	}
	return result
}

func executeBindFixture(t *testing.T, mode string, plan LiveHandlerPlan) map[string]any {
	t.Helper()
	r, err := NewLiveCoreRealm()
	if err != nil {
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
	function := func(name string, body func(LiveValue, []LiveValue) (LiveValue, error)) LiveValue {
		f, err := r.NativeFunction(name, 0, false, body)
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: f}
	}
	set := func(o LiveValue, key string, v LiveValue) {
		if err := o.Object.Set(str(key), v); err != nil {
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
	accessor := func(o LiveValue, key string, get, setter LiveValue) {
		_, err := o.Object.(LiveOwnPropertyObject).DefineOwnProperty(str(key), LiveProperty{Accessor: true, Getter: get, Setter: setter, Enumerable: true, Configurable: true})
		if err != nil {
			t.Fatal(err)
		}
	}
	update := func(o LiveValue, key string, u LivePropertyUpdate) {
		ok, err := liveApplyPropertyUpdate(o.Object.(LiveOwnPropertyObject), str(key), u)
		if err != nil || !ok {
			t.Fatal("descriptor update", ok, err)
		}
	}
	events := []any{}
	custom, boundThis := object(), object()
	set(custom, "tag", str("custom"))
	set(boundThis, "tag", str("bound"))
	var receiver, target, original LiveValue
	args := []LiveValue{}
	if strings.HasPrefix(mode, "bind-") {
		name := "f"
		constructor := true
		if mode == "bind-nonconstructor" {
			name = "original"
			constructor = false
		}
		f, err := NewLiveFunction(r.Functions, LiveFunctionOptions{Name: name, Length: 3, Strict: true, Constructor: constructor}, func(this LiveValue, a []LiveValue) (LiveValue, error) {
			thisKind := "other"
			if this.Object == boundThis.Object {
				thisKind = "bound"
			} else if this.Object == nil && this.Symbol == nil && this.Primitive.Kind == KindUndefined {
				thisKind = "undefined"
			}
			wired := []any{}
			sum := 0.0
			for _, v := range a {
				wired = append(wired, jsonWire(v))
				sum += v.Primitive.Num
			}
			events = append(events, map[string]any{"call_this": thisKind, "args": wired})
			if strings.HasPrefix(mode, "bind-construct") {
				set(this, "sum", num(sum))
				if mode == "bind-construct-return" {
					o := object()
					set(o, "replacement", LivePrimitive(Bool(true)))
					return o, nil
				}
			}
			return num(sum), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		original = LiveValue{Object: f}
		receiver = original
		target = get(LiveValue{Object: r.FunctionPrototype}, "bind")
		args = []LiveValue{boundThis, num(1)}
		switch mode {
		case "bind-basic", "bind-construct", "bind-construct-return", "bind-construct-shadow-prototype", "bind-nonconstructor":
		case "bind-no-args":
			args = nil
		case "bind-length-fraction":
			update(original, "length", LivePropertyUpdate{HasValue: true, Property: LiveProperty{Value: num(2.8)}})
		case "bind-length-infinity":
			update(original, "length", LivePropertyUpdate{HasValue: true, Property: LiveProperty{Value: num(math.Inf(1))}})
		case "bind-length-string":
			update(original, "length", LivePropertyUpdate{HasValue: true, Property: LiveProperty{Value: str("9")}})
		case "bind-length-negative":
			update(original, "length", LivePropertyUpdate{HasValue: true, Property: LiveProperty{Value: num(-3)}})
		case "bind-length-inherited":
			if _, err = f.Delete(str("length")); err != nil {
				t.Fatal(err)
			}
			_, err = custom.Object.(LiveOwnPropertyObject).DefineOwnProperty(str("length"), LiveProperty{Accessor: true, Getter: function("get length", func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "unexpected:length")
				return num(9), nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.SetPrototypeOf(custom); err != nil {
				t.Fatal(err)
			}
		case "bind-name-nonstring":
			update(original, "name", LivePropertyUpdate{HasValue: true, Property: LiveProperty{Value: LiveValue{Symbol: NewLiveSymbol("ignored")}}})
		case "bind-length-getter", "bind-length-throw":
			accessor(original, "length", function("get length", func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "length:get")
				if mode == "bind-length-throw" {
					return LiveValue{}, &LiveThrown{Value: num(53)}
				}
				return num(4), nil
			}), undef)
		case "bind-name-getter", "bind-name-throw":
			accessor(original, "name", function("get name", func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "name:get")
				if mode == "bind-name-throw" {
					return LiveValue{}, &LiveThrown{Value: num(53)}
				}
				return str("named"), nil
			}), undef)
		case "bind-prototype-null":
			if _, err = f.SetPrototypeOf(LivePrimitive(Null())); err != nil {
				t.Fatal(err)
			}
		case "bind-prototype-custom":
			if _, err = f.SetPrototypeOf(custom); err != nil {
				t.Fatal(err)
			}
		case "bind-proxy-order":
			receiver = LiveValue{Object: &bindProbeTarget{target: f, events: &events}}
		case "bind-noncallable":
			receiver = num(7)
		case "bind-nested":
			receiver, err = liveInvoke(target, original, []LiveValue{boundThis, num(1)})
			if err != nil {
				t.Fatal(err)
			}
			ignored := object()
			set(ignored, "tag", str("ignored"))
			args = []LiveValue{ignored, num(2)}
		case "bind-instance-custom":
			_, err = f.DefineOwnProperty(LiveHasInstanceKey(), LiveProperty{Value: function("", func(_ LiveValue, a []LiveValue) (LiveValue, error) {
				events = append(events, "instance:"+FormatNumber(a[0].Primitive.Num))
				return num(73), nil
			})})
			if err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("unknown bound mode", mode)
		}
	} else {
		receiver = array(num(1), num(2))
		target = get(LiveValue{Object: r.ArrayPrototype}, "unshift")
		args = []LiveValue{num(7), num(8)}
		switch mode {
		case "unshift-basic":
		case "unshift-holes":
			receiver, err = r.newArray([]LiveValue{num(3)})
			if err != nil {
				t.Fatal(err)
			}
			set(receiver, "1", str("x"))
			args = []LiveValue{str("a")}
		case "unshift-inherited":
			receiver, err = r.newArray([]LiveValue{num(2)})
			if err != nil {
				t.Fatal(err)
			}
			p, err := NewLiveOrdinaryObject(LiveValue{Object: r.ArrayPrototype}, r.Coercion)
			if err != nil {
				t.Fatal(err)
			}
			set(LiveValue{Object: p}, "0", str("P"))
			if _, err = receiver.Object.(*LiveArray).SetPrototypeOf(LiveValue{Object: p}); err != nil {
				t.Fatal(err)
			}
			args = []LiveValue{str("a")}
		case "unshift-generic":
			receiver = object()
			set(receiver, "0", str("a"))
			set(receiver, "2", str("c"))
			set(receiver, "length", num(3))
			args = []LiveValue{str("x")}
		case "unshift-empty":
			args = nil
		case "unshift-readonly-length":
			update(receiver, "length", LivePropertyUpdate{HasWritable: true})
			args = nil
		case "unshift-locked-index":
			update(receiver, "1", LivePropertyUpdate{HasWritable: true})
			args = []LiveValue{num(7)}
		case "unshift-getter-mutation":
			receiver = object()
			accessor(receiver, "1", function("get 1", func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "get:1")
				if _, err := receiver.Object.(LiveDeletable).Delete(str("0")); err != nil {
					t.Fatal(err)
				}
				return str("b"), nil
			}), undef)
			set(receiver, "0", str("a"))
			set(receiver, "length", num(2))
			args = []LiveValue{str("x")}
		case "unshift-string":
			receiver = str("ab")
			args = []LiveValue{str("x")}
		case "unshift-null":
			receiver = LivePrimitive(Null())
		case "unshift-length-coercion":
			receiver = object()
			set(receiver, "0", str("a"))
			accessor(receiver, "length", function("get length", func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "length:get")
				n := object()
				set(n, "valueOf", function("valueOf", func(LiveValue, []LiveValue) (LiveValue, error) {
					events = append(events, "length:number")
					return num(1), nil
				}))
				return n, nil
			}), function("set length", func(_ LiveValue, a []LiveValue) (LiveValue, error) {
				events = append(events, "length:set:"+FormatNumber(a[0].Primitive.Num))
				return undef, nil
			}))
			args = []LiveValue{str("x")}
		case "unshift-delete-locked":
			receiver = object()
			set(receiver, "1", str("b"))
			set(receiver, "length", num(2))
			update(receiver, "1", LivePropertyUpdate{HasConfigurable: true})
			args = []LiveValue{str("x")}
		default:
			t.Fatal("unknown unshift mode", mode)
		}
	}
	list := array(args...)
	input := []LiveValue{receiver, target, list}
	cursor := 0
	h := r.HandlerIO()
	h.Calls = &LiveCallRuntime{MetadataKey: str("metadata")}
	h.Read = func(string) (LiveValue, error) {
		events = append(events, "read:value")
		if cursor >= len(input) {
			return LiveValue{}, fmt.Errorf("bind fixture underflow")
		}
		v := input[cursor]
		cursor++
		return v, nil
	}
	h.Store = func(LiveValue) error { return fmt.Errorf("unexpected bind fixture destination") }
	state := &LiveControlState{Frame: &LiveControlFrame{PC: num(1), Scope: &LiveScope{}, Result: str("old")}}
	_, runErr := plan.Execute(h, state, [4]LiveValue{})
	returned := undef
	var shape, after map[string]any
	if runErr == nil {
		returned = state.Frame.Result
		if strings.HasPrefix(mode, "bind-") {
			bound := returned
			prototype, err := bound.Object.(LivePrototypeObject).GetPrototypeOf()
			if err != nil {
				t.Fatal(err)
			}
			label := "other"
			switch prototype.Object {
			case r.FunctionPrototype:
				label = "Function.prototype"
			case custom.Object:
				label = "custom"
			case nil:
				if prototype.Primitive.Kind == KindNull {
					label = "null"
				}
			}
			toString := get(LiveValue{Object: r.FunctionPrototype}, "toString")
			source, err := liveInvoke(toString, bound, nil)
			if err != nil {
				t.Fatal(err)
			}
			shape = map[string]any{"own": bindProps(t, bound.Object), "prototype": label, "source": jsonWire(source)}
			if strings.HasPrefix(mode, "bind-construct") || mode == "bind-nonconstructor" {
				if mode == "bind-construct-shadow-prototype" {
					p := object()
					set(p, "ignored", LivePrimitive(Bool(true)))
					set(bound, "prototype", p)
				}
				value, err := bound.Object.(LiveConstructable).Construct([]LiveValue{num(2)})
				runErr = err
				if err == nil {
					returned = value
					isBound, err := LiveInstanceOf(returned, bound)
					if err != nil {
						t.Fatal(err)
					}
					isTarget, err := LiveInstanceOf(returned, original)
					if err != nil {
						t.Fatal(err)
					}
					after = map[string]any{"own": bindProps(t, returned.Object), "instance_of_bound": isBound, "instance_of_target": isTarget}
				}
			} else if mode == "bind-instance-custom" {
				matched, err := LiveInstanceOf(num(7), bound)
				runErr = err
				if err == nil {
					returned = LivePrimitive(Bool(matched))
				}
			} else {
				value, err := liveInvoke(bound, undef, []LiveValue{num(2), num(3)})
				runErr = err
				if err == nil {
					returned = value
				}
			}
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
			errorText = liveValueType(thrown.Value) + ":" + toString(thrown.Value.Primitive)
		}
	}
	out := map[string]any{"opcode": 167, "mode": mode, "events": events, "consumed": cursor, "error": errorText, "result": jsonWire(returned)}
	if shape != nil {
		out["bound"] = shape
	}
	if after != nil {
		out["after"] = after
	}
	if strings.HasPrefix(mode, "unshift-") && receiver.Object != nil {
		out["receiver"] = bindProps(t, receiver.Object)
	}
	return out
}

func TestLiveBindMatchesOriginalHandlers(t *testing.T) {
	b, err := os.ReadFile("testdata/livebind-original.json")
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
			t.Fatal("unsupported original bound handler")
		}
		for _, expected := range handler.Cases {
			count++
			mode := expected["mode"].(string)
			t.Run(mode, func(t *testing.T) {
				actual := executeBindFixture(t, mode, plan)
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
	if count != 34 {
		t.Fatal("incomplete original bound fixture", count)
	}
}
