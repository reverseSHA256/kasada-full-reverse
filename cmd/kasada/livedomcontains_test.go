package main

import (
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestDeclaredDOMContainsTree(t *testing.T) {
	r, err := vm.NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	if err = installBootstrapDOMFixture(r, func(string, []vm.LiveValue) {}, vm.LiveValue{Object: r.Global}); err != nil {
		t.Fatal(err)
	}
	key := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	get := func(o vm.LiveValue, name string) vm.LiveValue {
		v, e := o.Object.Get(key(name))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	call := func(o vm.LiveValue, name string, args ...vm.LiveValue) vm.LiveValue {
		fn := get(o, name)
		v, e := fn.Object.(vm.LiveCallable).Call(o, args)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	document := get(vm.LiveValue{Object: r.Global}, "document")
	body, html := get(document, "body"), get(document, "documentElement")
	parent, child := call(document, "createElement", key("div")), call(document, "createElement", key("iframe"))
	check := func(owner, node vm.LiveValue, want bool) {
		t.Helper()
		got := call(owner, "contains", node)
		if got.Primitive.Kind != vm.KindBoolean || got.Primitive.Bool != want {
			t.Fatalf("contains = %v, want %v", got, want)
		}
	}
	check(body, body, true)
	check(body, vm.LivePrimitive(vm.Null()), false)
	check(body, vm.LivePrimitive(vm.Undefined()), false)
	check(body, parent, false)
	call(parent, "appendChild", child)
	call(body, "appendChild", parent)
	check(body, child, true)
	check(html, child, true)
	check(child, parent, false)
	// A DOM method reads the host tree, without consulting script getters.
	getter, err := r.NativeFunction("get", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		t.Fatal("contains invoked parentNode getter")
		return vm.LiveValue{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = child.Object.(vm.LiveOwnPropertyObject).DefineOwnProperty(key("parentNode"), vm.LiveProperty{Accessor: true, Getter: vm.LiveValue{Object: getter}, Configurable: true}); err != nil {
		t.Fatal(err)
	}
	check(body, child, true)
	// Restore the fixture's writable data slot before using its removeChild.
	if _, err = child.Object.(vm.LiveOwnPropertyObject).DefineOwnProperty(key("parentNode"), vm.LiveProperty{Value: parent, Writable: true, Enumerable: true, Configurable: true}); err != nil {
		t.Fatal(err)
	}
	call(parent, "removeChild", child)
	check(body, child, false)
}

func TestXHRBinaryCaptureCopiesViewAtSend(t *testing.T) {
	liveCapturedXHRs = nil
	t.Cleanup(func() { liveCapturedXHRs = nil })
	r, err := vm.NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	if err = installBootstrapXHRFixture(r, func(string, []vm.LiveValue) {}); err != nil {
		t.Fatal(err)
	}
	key := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	ctor, err := r.Global.Get(key("XMLHttpRequest"))
	if err != nil {
		t.Fatal(err)
	}
	xhr, err := ctor.Object.(interface {
		Construct([]vm.LiveValue) (vm.LiveValue, error)
	}).Construct(nil)
	if err != nil {
		t.Fatal(err)
	}
	call := func(name string, args ...vm.LiveValue) {
		fn, e := xhr.Object.Get(key(name))
		if e != nil {
			t.Fatal(e)
		}
		if _, e = fn.Object.(vm.LiveCallable).Call(xhr, args); e != nil {
			t.Fatal(e)
		}
	}
	callback, err := r.NativeFunction("onreadystatechange", 1, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		t.Fatal("inspection must not deliver an invented response")
		return vm.LiveValue{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = xhr.Object.Set(key("onreadystatechange"), vm.LiveValue{Object: callback}); err != nil {
		t.Fatal(err)
	}
	call("addEventListener", key("load"), vm.LiveValue{Object: callback})
	call("open", key("POST"), key("/tl"))
	call("setRequestHeader", key("Content-Type"), key("application/octet-stream"))
	bytes, err := r.NewUint8ArrayBytes([]byte{0, 2, 4, 6})
	if err != nil {
		t.Fatal(err)
	}
	call("send", bytes)
	if err = bytes.Object.Set(key("0"), vm.LivePrimitive(vm.Number(255))); err != nil {
		t.Fatal(err)
	}
	if len(liveCapturedXHRs) != 1 {
		t.Fatalf("captures=%d", len(liveCapturedXHRs))
	}
	got := liveCapturedXHRs[0]
	if got.Method != "POST" || got.URL != "/tl" || got.Headers["Content-Type"] != "application/octet-stream" || string(got.Body) != string([]byte{0, 2, 4, 6}) {
		t.Fatalf("wrong capture: %+v", got)
	}
	if got.AtSend["onreadystatechange"] != "callable" || got.AtSend["onload"] != "undefined" || got.AtSend["registered_listeners"].(map[string]int)["load"] != 1 {
		t.Fatalf("response callback inspection lost handlers: %v", got.AtSend)
	}
	if err = xhr.Object.Set(key("onload"), vm.LiveValue{Object: callback}); err != nil {
		t.Fatal(err)
	}
	if liveXHRResponseSurface(got)["onload"] != "callable" || got.AtSend["onload"] != "undefined" {
		t.Fatal("send snapshot changed or late callback was lost")
	}
}
