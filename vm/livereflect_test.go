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

// This is only the explicit Proxy receiver in the original experiment, with
// separate own-descriptor and partial-definition boundaries. No fallback to
// complete descriptors is provided: that was the production bug under test.
type reflectReceiverProbe struct {
	target LiveObject
	events *[]any
}

func (p *reflectReceiverProbe) Get(k LiveValue) (LiveValue, error) { return p.target.Get(k) }
func (p *reflectReceiverProbe) Set(k, v LiveValue) error           { return p.target.Set(k, v) }
func (p *reflectReceiverProbe) Has(k LiveValue) (bool, error)      { return p.target.Has(k) }
func (p *reflectReceiverProbe) OwnProperty(k LiveValue) (LiveProperty, bool, error) {
	*p.events = append(*p.events, "own:"+k.Primitive.Str)
	return liveOwnDescriptor(p.target, k)
}
func (p *reflectReceiverProbe) DefinePropertyDescriptor(k LiveValue, d LivePropertyUpdate) (bool, error) {
	keys := []string{}
	if d.HasValue {
		keys = append(keys, "value")
	}
	if d.HasWritable {
		keys = append(keys, "writable")
	}
	if d.HasGetter {
		keys = append(keys, "get")
	}
	if d.HasSetter {
		keys = append(keys, "set")
	}
	if d.HasEnumerable {
		keys = append(keys, "enumerable")
	}
	if d.HasConfigurable {
		keys = append(keys, "configurable")
	}
	*p.events = append(*p.events, "define:"+k.Primitive.Str+":"+strings.Join(keys, ","))
	return liveDefinePropertyUpdate(p.target, k, d)
}

func executeReflectFixture(t *testing.T, mode string, plan LiveHandlerPlan) map[string]any {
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
	set := func(o LiveValue, k LiveValue, v LiveValue) {
		if err := o.Object.Set(k, v); err != nil {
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
	data := func(o LiveValue, k string, v LiveValue) { set(o, str(k), v) }
	function := func(body func(LiveValue, []LiveValue) (LiveValue, error)) LiveValue {
		f, err := r.NativeFunction("", 0, false, body)
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: f}
	}
	access := func(o LiveValue, k string, get, set LiveValue) {
		ok, err := o.Object.(LiveOwnPropertyObject).DefineOwnProperty(str(k), LiveProperty{Accessor: true, Getter: get, Setter: set, Enumerable: true, Configurable: true})
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	update := func(o LiveValue, k string, d LivePropertyUpdate) {
		ok, err := liveDefinePropertyUpdate(o.Object, str(k), d)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	array := func(values ...LiveValue) LiveValue {
		v, err := r.arrayValues(values)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	events := []any{}
	subject, receiver, proto := object(), object(), object()
	data(subject, "x", num(7))
	data(receiver, "tag", str("receiver"))
	data(proto, "p", num(11))
	sym := LiveValue{Symbol: NewLiveSymbol("s")}
	var wire func(LiveValue) any
	var props func(LiveObject) []any
	props = func(o LiveObject) []any {
		keys, err := liveOwnKeys(o)
		if err != nil {
			t.Fatal(err)
		}
		result := []any{}
		for _, key := range keys {
			d, present, err := liveOwnDescriptor(o, key)
			if err != nil || !present {
				t.Fatal(present, err)
			}
			p := map[string]any{"key": wire(key), "enumerable": d.Enumerable, "configurable": d.Configurable}
			if d.Accessor {
				p["get"], p["set"] = wire(d.Getter), wire(d.Setter)
			} else {
				p["value"], p["writable"] = wire(d.Value), d.Writable
			}
			result = append(result, p)
		}
		return result
	}
	wire = func(v LiveValue) any {
		if v.Object != nil {
			switch v.Object {
			case subject.Object:
				return "target"
			case receiver.Object:
				return "receiver"
			case proto.Object:
				return "prototype"
			case r.ObjectPrototype:
				return "Object.prototype"
			case r.StringPrototype:
				return "String.prototype"
			}
			if a, ok := v.Object.(*LiveArray); ok {
				length, _, err := a.OwnProperty(str("length"))
				if err != nil {
					t.Fatal(err)
				}
				values := []any{}
				for i := 0; i < int(length.Value.Primitive.Num); i++ {
					value, err := a.Get(str(fmt.Sprint(i)))
					if err != nil {
						t.Fatal(err)
					}
					values = append(values, wire(value))
				}
				return values
			}
			if liveIsCallable(v) {
				return "function"
			}
			return props(v.Object)
		}
		if v.Symbol != nil {
			return "symbol:Symbol(" + v.Symbol.Description() + ")"
		}
		switch v.Primitive.Kind {
		case KindNull:
			return "null"
		case KindUndefined:
			return "undefined"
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
	key := func() LiveValue {
		o := object()
		set(o, LiveToPrimitiveKey(), function(func(_ LiveValue, a []LiveValue) (LiveValue, error) {
			events = append(events, "key:"+a[0].Primitive.Str)
			return str("x"), nil
		}))
		return o
	}
	getter := function(func(this LiveValue, _ []LiveValue) (LiveValue, error) {
		kind := "other"
		if this.Object == receiver.Object {
			kind = "receiver"
		} else if this.Object == subject.Object {
			kind = "target"
		}
		events = append(events, "get:"+kind)
		if mode == "get-throw" {
			return LiveValue{}, &LiveThrown{Value: num(53)}
		}
		return this.Object.Get(str("tag"))
	})
	owner := get(LiveValue{Object: r.Global}, "Reflect")
	args := []LiveValue{subject, str("x")}
	method := ""
	if strings.HasPrefix(mode, "object-") {
		owner = LiveValue{Object: r.Object}
	}
	switch mode {
	case "get":
		method = "get"
	case "get-receiver", "get-throw":
		access(subject, "x", getter, undef)
		method = "get"
		args = append(args, receiver)
	case "get-key":
		method = "get"
		args[1] = key()
	case "get-null":
		method = "get"
		args[0] = LivePrimitive(Null())
	case "get-invalid-key-order":
		method = "get"
		args = []LiveValue{num(7), key()}
	case "get-reentrant":
		access(subject, "x", function(func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, "outer:get")
			v, err := liveInvoke(get(owner, "get"), owner, []LiveValue{proto, str("p"), receiver})
			if err != nil {
				return LiveValue{}, err
			}
			events = append(events, "inner:return:"+toString(v.Primitive))
			return v, nil
		}), undef)
		method = "get"
		args = append(args, receiver)
	case "set-reentrant-throw":
		access(subject, "x", undef, function(func(_ LiveValue, a []LiveValue) (LiveValue, error) {
			events = append(events, "outer:set")
			if _, err := liveInvoke(get(owner, "set"), owner, []LiveValue{receiver, str("got"), a[0]}); err != nil {
				return LiveValue{}, err
			}
			return LiveValue{}, &LiveThrown{Value: num(53)}
		}))
		method = "set"
		args = append(args, num(19), receiver)
	case "set-key-throws":
		k := object()
		set(k, LiveToPrimitiveKey(), function(func(_ LiveValue, a []LiveValue) (LiveValue, error) {
			events = append(events, "key:"+a[0].Primitive.Str)
			return LiveValue{}, &LiveThrown{Value: num(53)}
		}))
		method = "set"
		args = []LiveValue{subject, k, num(19)}
	case "apply-basic", "apply-null-list", "apply-invalid-target", "apply-list-mutate":
		f := function(func(this LiveValue, a []LiveValue) (LiveValue, error) {
			values := []string{}
			for _, v := range a {
				values = append(values, wire(v).(string))
			}
			events = append(events, fmt.Sprintf("invoke:%t:%s", this.Object == receiver.Object, strings.Join(values, ",")))
			return num(float64(len(a))), nil
		})
		list := array(num(19), num(23))
		switch mode {
		case "apply-null-list":
			list = LivePrimitive(Null())
		case "apply-invalid-target":
			f = num(7)
			list = object()
			access(list, "length", function(func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "unexpected:length")
				return num(1), nil
			}), undef)
		case "apply-list-mutate":
			list = object()
			data(list, "1", num(9))
			data(list, "2", num(0))
			access(list, "length", function(func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "list:length")
				return num(3), nil
			}), undef)
			access(list, "0", function(func(this LiveValue, _ []LiveValue) (LiveValue, error) {
				events = append(events, "list:0")
				if _, err := this.Object.(*LiveOrdinaryObject).Delete(str("1")); err != nil {
					return LiveValue{}, err
				}
				return num(7), this.Object.Set(str("2"), num(11))
			}), undef)
		}
		method = "apply"
		args = []LiveValue{f, receiver, list}
	case "set":
		method = "set"
		args = append(args, num(19))
	case "set-receiver":
		method = "set"
		args = append(args, num(19), receiver)
	case "set-setter":
		access(subject, "x", undef, function(func(this LiveValue, a []LiveValue) (LiveValue, error) {
			events = append(events, fmt.Sprintf("set:%t:%s", this.Object == receiver.Object, toString(a[0].Primitive)))
			return undef, this.Object.Set(str("got"), a[0])
		}))
		method = "set"
		args = append(args, num(19), receiver)
	case "set-readonly":
		update(subject, "x", LivePropertyUpdate{HasWritable: true})
		method = "set"
		args = append(args, num(19))
	case "set-primitive-receiver":
		method = "set"
		args = append(args, num(19), num(7))
	case "set-receiver-accessor":
		access(receiver, "x", getter, function(func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, "unexpected:set")
			return undef, nil
		}))
		method = "set"
		args = append(args, num(19), receiver)
	case "set-receiver-host", "set-new-receiver-host":
		if mode == "set-receiver-host" {
			data(receiver, "x", num(3))
		}
		method = "set"
		args = append(args, num(19), LiveValue{Object: &reflectReceiverProbe{receiver.Object, &events}})
	case "has":
		method = "has"
	case "has-inherited":
		if _, err := liveSetPrototype(subject.Object, proto); err != nil {
			t.Fatal(err)
		}
		method = "has"
		args[1] = str("p")
	case "delete":
		method = "deleteProperty"
	case "delete-locked":
		update(subject, "x", LivePropertyUpdate{HasConfigurable: true})
		method = "deleteProperty"
	case "define", "define-locked":
		if mode == "define-locked" {
			update(subject, "x", LivePropertyUpdate{HasWritable: true, HasConfigurable: true})
		}
		d := object()
		data(d, "value", num(19))
		method = "defineProperty"
		args = append(args, d)
	case "descriptor":
		method = "getOwnPropertyDescriptor"
	case "descriptor-missing":
		method = "getOwnPropertyDescriptor"
		args[1] = str("absent")
	case "own-keys":
		data(subject, "2", num(9))
		data(subject, "a", num(11))
		set(subject, sym, num(13))
		method = "ownKeys"
		args = []LiveValue{subject}
	case "prototype":
		method = "getPrototypeOf"
		args = []LiveValue{subject}
	case "prototype-set", "prototype-cycle", "prototype-locked":
		if mode == "prototype-cycle" {
			if _, err := liveSetPrototype(proto.Object, subject); err != nil {
				t.Fatal(err)
			}
		}
		if mode == "prototype-locked" {
			subject.Object.(*LiveOrdinaryObject).PreventExtensions()
		}
		method = "setPrototypeOf"
		args = []LiveValue{subject, proto}
	case "extensible":
		method = "isExtensible"
		args = []LiveValue{subject}
	case "prevent":
		method = "preventExtensions"
		args = []LiveValue{subject}
	case "object-prototype-primitive":
		method = "getPrototypeOf"
		args = []LiveValue{str("hi")}
	case "object-prototype-null":
		method = "getPrototypeOf"
		args = []LiveValue{LivePrimitive(Null())}
	case "object-set-primitive":
		method = "setPrototypeOf"
		args = []LiveValue{num(7), proto}
	case "object-set-invalid-prototype":
		method = "setPrototypeOf"
		args = []LiveValue{num(7), num(3)}
	case "object-create":
		d, ds := object(), object()
		data(d, "value", num(19))
		data(d, "enumerable", LivePrimitive(Bool(true)))
		data(ds, "a", d)
		method = "create"
		args = []LiveValue{proto, ds}
	case "object-create-invalid":
		method = "create"
		args = []LiveValue{num(7)}
	case "object-descriptor-string":
		method = "getOwnPropertyDescriptor"
		args = []LiveValue{str("hi"), str("0")}
	case "object-descriptors":
		access(subject, "a", getter, undef)
		set(subject, sym, num(13))
		method = "getOwnPropertyDescriptors"
		args = []LiveValue{subject}
	case "object-names", "object-symbols", "object-keys", "object-values", "object-entries":
		data(subject, "2", num(9))
		data(subject, "a", num(11))
		set(subject, sym, num(13))
		ok, err := subject.Object.(LiveOwnPropertyObject).DefineOwnProperty(str("hidden"), LiveProperty{Value: num(17)})
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		method = strings.TrimPrefix(mode, "object-")
		if method == "names" {
			method = "getOwnPropertyNames"
		} else if method == "symbols" {
			method = "getOwnPropertySymbols"
		}
		args = []LiveValue{subject}
	case "object-values-mutate", "object-values-throw":
		access(subject, "x", function(func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, "get:x")
			if _, err := subject.Object.(*LiveOrdinaryObject).Delete(str("a")); err != nil {
				return LiveValue{}, err
			}
			data(subject, "b", num(23))
			if mode == "object-values-throw" {
				return LiveValue{}, &LiveThrown{Value: num(53)}
			}
			return num(19), nil
		}), undef)
		data(subject, "a", num(11))
		method = "values"
		args = []LiveValue{subject}
	case "object-define-many", "object-define-many-convert-throw", "object-define-many-write-throw":
		d, ds := object(), object()
		data(d, "value", num(19))
		data(d, "enumerable", LivePrimitive(Bool(true)))
		data(ds, "a", d)
		access(ds, "b", function(func(LiveValue, []LiveValue) (LiveValue, error) {
			events = append(events, "descriptor:b")
			if mode == "object-define-many-convert-throw" {
				return LiveValue{}, &LiveThrown{Value: num(53)}
			}
			d := object()
			data(d, "value", num(23))
			data(d, "enumerable", LivePrimitive(Bool(true)))
			return d, nil
		}), undef)
		if mode == "object-define-many-write-throw" {
			ok, err := subject.Object.(LiveOwnPropertyObject).DefineOwnProperty(str("b"), LiveProperty{Value: num(3)})
			if err != nil || !ok {
				t.Fatal(ok, err)
			}
		}
		method = "defineProperties"
		args = []LiveValue{subject, ds}
	case "object-prevent-primitive":
		method = "preventExtensions"
		args = []LiveValue{num(7)}
	case "object-extensible-primitive":
		method = "isExtensible"
		args = []LiveValue{num(7)}
	case "object-freeze", "object-seal", "object-frozen", "object-sealed", "object-frozen-primitive", "object-freeze-accessor", "object-freeze-array":
		args = []LiveValue{subject}
		if mode == "object-freeze-accessor" {
			access(subject, "a", getter, undef)
		}
		if mode == "object-freeze-array" {
			subject = array(num(7), num(9))
			args = []LiveValue{subject}
		}
		if mode == "object-frozen-primitive" {
			args = []LiveValue{num(7)}
		}
		if mode == "object-frozen" || mode == "object-sealed" {
			if _, err := r.integrity(subject, true, false); err != nil {
				t.Fatal(err)
			}
		}
		method = "freeze"
		if mode == "object-seal" {
			method = "seal"
		} else if mode == "object-sealed" {
			method = "isSealed"
		} else if strings.HasPrefix(mode, "object-frozen") {
			method = "isFrozen"
		}
	case "object-has-own":
		method = "hasOwn"
		args = []LiveValue{subject, key()}
	case "object-is-nan":
		method = "is"
		args = []LiveValue{num(math.NaN()), num(math.NaN())}
	case "object-is-zero":
		method = "is"
		args = []LiveValue{num(0), num(math.Copysign(0, -1))}
	case "object-assign", "object-assign-getter", "object-assign-setter", "object-assign-throw", "object-assign-primitives", "object-assign-write-throw":
		method = "assign"
		source := object()
		data(source, "a", num(19))
		set(source, sym, num(23))
		if mode == "object-assign-getter" || mode == "object-assign-throw" {
			access(source, "a", function(func(LiveValue, []LiveValue) (LiveValue, error) {
				events = append(events, "source:a")
				data(source, "b", num(31))
				if mode == "object-assign-throw" {
					return LiveValue{}, &LiveThrown{Value: num(53)}
				}
				return num(19), nil
			}), undef)
		}
		if mode == "object-assign-setter" {
			access(subject, "a", undef, function(func(this LiveValue, a []LiveValue) (LiveValue, error) {
				events = append(events, "target:a:"+toString(a[0].Primitive))
				return undef, this.Object.Set(str("got"), a[0])
			}))
		}
		args = []LiveValue{subject, source}
		if mode == "object-assign-primitives" {
			args = []LiveValue{subject, LivePrimitive(Null()), str("hi"), num(7)}
		}
		if mode == "object-assign-write-throw" {
			update(subject, "x", LivePropertyUpdate{HasWritable: true})
			data(source, "x", num(23))
		}
	default:
		t.Fatal("unknown reflection probe", mode)
	}
	target := get(owner, method)
	input := []LiveValue{owner, target, array(args...)}
	state := &LiveControlState{Frame: &LiveControlFrame{Result: str("old")}}
	h := r.HandlerIO()
	cursor := 0
	h.Calls = &LiveCallRuntime{MetadataKey: str("metadata")}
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
			errorText = wire(thrown.Value).(string)
		}
	}
	prototype, err := livePrototype(subject.Object)
	if err != nil {
		t.Fatal(err)
	}
	extensible, err := liveExtensible(subject.Object)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"opcode": 167, "mode": mode, "events": events, "consumed": cursor, "error": errorText, "result": wire(returned), "subject": props(subject.Object), "receiver": props(receiver.Object), "prototype": wire(prototype), "extensible": extensible}
}

func TestLiveReflectionMatchesOriginalHandlers(t *testing.T) {
	b, err := os.ReadFile("testdata/livereflect-original.json")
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
			t.Fatal("unsupported reflection source")
		}
		for _, expected := range handler.Cases {
			count++
			mode := expected["mode"].(string)
			t.Run(mode, func(t *testing.T) {
				actual := executeReflectFixture(t, mode, plan)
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
	if count != 72 {
		t.Fatal("incomplete reflection fixture", count)
	}
}
