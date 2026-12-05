package main

import (
	"errors"
	"reflect"
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// Reference: the two real Chrome 155 MediaQueryList measurements under
// evidence/2026-10-21/sso-reload/measure-mql-{descriptors,calls}/.
func TestMediaQueryListMeasuredShape(t *testing.T) {
	r, err := vm.NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = installLive904Fixtures(r); err != nil {
		t.Fatal(err)
	}
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	errorText := func(err error) string {
		var thrown *vm.LiveThrown
		if !errors.As(err, &thrown) || thrown.Value.Object == nil {
			return "not a JavaScript Error object"
		}
		name, _ := thrown.Value.Object.Get(str("name"))
		message, _ := thrown.Value.Object.Get(str("message"))
		return name.Primitive.Str + ": " + message.Primitive.Str
	}
	match, err := r.Global.Get(str("matchMedia"))
	if err != nil {
		t.Fatal(err)
	}
	fn := match.Object.(vm.LiveCallable)
	a, err := fn.Call(vm.LiveValue{Object: r.Global}, []vm.LiveValue{str("(hover: hover)")})
	if err != nil {
		t.Fatal(err)
	}
	b, err := fn.Call(vm.LiveValue{Object: r.Global}, []vm.LiveValue{str("(hover: none)")})
	if err != nil {
		t.Fatal(err)
	}
	names := func(o vm.LiveObject) []string {
		keys, e := o.(vm.LiveOrdinaryEnumerable).OrdinaryOwnKeys()
		if e != nil {
			t.Fatal(e)
		}
		out := []string{}
		for _, key := range keys {
			if key.Symbol == nil {
				out = append(out, key.Primitive.Str)
			}
		}
		return out
	}
	if got := names(a.Object); len(got) != 0 {
		t.Fatalf("instance own names=%v, Chrome=[]", got)
	}
	p, _ := a.Object.(vm.LivePrototypeObject).GetPrototypeOf()
	bp, _ := b.Object.(vm.LivePrototypeObject).GetPrototypeOf()
	if p.Object != bp.Object {
		t.Fatal("lists must share a prototype")
	}
	want := []string{"media", "matches", "onchange", "addListener", "removeListener", "constructor"}
	if got := names(p.Object); !reflect.DeepEqual(got, want) {
		t.Fatalf("prototype names=%v, Chrome=%v", got, want)
	}
	for _, name := range []string{"media", "matches", "onchange"} {
		d, ok, e := p.Object.(vm.LiveOwnPropertyObject).OwnProperty(str(name))
		if e != nil || !ok || !d.Accessor || !d.Enumerable || !d.Configurable || d.Getter.Object == nil {
			t.Fatalf("%s descriptor differs: %+v", name, d)
		}
		if (d.Setter.Object != nil) != (name == "onchange") {
			t.Fatalf("%s setter differs", name)
		}
		if _, e = d.Getter.Object.(vm.LiveCallable).Call(vm.LiveValue{Object: r.ObjectPrototype}, nil); errorText(e) != "TypeError: Illegal invocation" {
			t.Fatalf("%s getter receiver error differs: %s", name, errorText(e))
		}
	}
	if err = a.Object.Set(str("matches"), vm.LivePrimitive(vm.Bool(false))); err != nil {
		t.Fatal(err)
	}
	value, _ := a.Object.Get(str("matches"))
	if value.Primitive.Kind != vm.KindBoolean || !value.Primitive.Bool {
		t.Fatal("read-only matches was changed")
	}
	if err = a.Object.Set(str("onchange"), str("not callable")); err != nil {
		t.Fatal(err)
	}
	value, _ = a.Object.Get(str("onchange"))
	if value.Primitive.Kind != vm.KindNull {
		t.Fatal("non-callable onchange must become null")
	}
	if len(names(a.Object)) != 0 {
		t.Fatal("accessor assignment created own properties")
	}
	ctor, _ := r.Global.Get(str("MediaQueryList"))
	linked, _ := p.Object.Get(str("constructor"))
	if ctor.Object != linked.Object {
		t.Fatal("prototype constructor must identify the global constructor")
	}
	if _, e := ctor.Object.(vm.LiveCallable).Call(vm.LivePrimitive(vm.Undefined()), nil); errorText(e) != "TypeError: Illegal constructor" {
		t.Fatalf("constructor call error differs: %s", errorText(e))
	}
	if _, e := ctor.Object.(vm.LiveConstructable).Construct(nil); errorText(e) != "TypeError: Failed to construct 'MediaQueryList': Illegal constructor" {
		t.Fatalf("construction error differs: %s", errorText(e))
	}
	d, ok, e := ctor.Object.(vm.LiveOwnPropertyObject).OwnProperty(str("prototype"))
	if e != nil || !ok || d.Value.Object != p.Object || d.Writable || d.Enumerable || d.Configurable {
		t.Fatal("constructor prototype descriptor differs")
	}
	event, _ := r.Global.Get(str("EventTarget"))
	eventProto, _ := event.Object.Get(str("prototype"))
	parent, _ := p.Object.(vm.LivePrototypeObject).GetPrototypeOf()
	if parent.Object != eventProto.Object {
		t.Fatal("MediaQueryList prototype must inherit EventTarget.prototype")
	}
	tag, _ := p.Object.Get(vm.LiveToStringTagKey())
	if tag.Primitive.Str != "MediaQueryList" {
		t.Fatal("missing MediaQueryList tag")
	}
}
