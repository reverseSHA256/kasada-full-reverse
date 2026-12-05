package main

import (
	"reflect"
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestConstructorPrototypeInstallerReplacesEmptyRequestPlaceholder(t *testing.T) {
	r, err := vm.NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	request, err := r.NativeFunction("Request", 1, true, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		return vm.LivePrimitive(vm.Undefined()), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	empty, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = request.DefineOwnProperty(str("prototype"), vm.LiveProperty{Value: vm.LiveValue{Object: empty}, Writable: true}); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Global.DefineOwnProperty(str("Request"), vm.LiveProperty{Value: vm.LiveValue{Object: request}, Writable: true}); err != nil {
		t.Fatal(err)
	}
	installed, err := installLiveConstructorPrototypes(r)
	if err != nil {
		t.Fatal(err)
	}
	if installed != 1 {
		t.Fatalf("installed %d prototypes, want 1", installed)
	}
	value, err := request.Get(str("prototype"))
	if err != nil {
		t.Fatal(err)
	}
	prototype := value.Object.(*vm.LiveOrdinaryObject)
	keys, err := prototype.OrdinaryOwnKeys()
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(keys))
	for _, key := range keys {
		if key.Symbol == nil {
			names = append(names, key.Primitive.Str)
		}
	}
	want := []string{"adAuctionHeaders", "body", "cache", "credentials", "duplex", "headers", "integrity", "keepalive", "method", "mode", "priority", "privateToken", "redirect", "referrer", "referrerPolicy", "signal", "targetAddressSpace", "constructor"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("Request.prototype names = %v", names)
	}
	descriptor, present, err := prototype.OwnProperty(str("body"))
	if err != nil || !present || !descriptor.Accessor || !descriptor.Enumerable || !descriptor.Configurable || descriptor.Getter.Object == nil {
		t.Fatalf("body descriptor = %+v, present=%t, err=%v", descriptor, present, err)
	}
}

func TestFullFixtureRetainsMeasuredRequestPrototype(t *testing.T) {
	r, err := vm.NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	fixtures, err := installLive904Fixtures(r)
	if err != nil {
		t.Fatal(err)
	}
	if fixtures.CtorPrototypes == 0 {
		t.Fatal("constructor prototype installer did not replace any placeholders")
	}
	request, err := r.Global.Get(vm.LivePrimitive(vm.String("Request")))
	if err != nil || request.Object == nil {
		t.Fatalf("Request global = %v, %v", request, err)
	}
	prototype, err := request.Object.Get(vm.LivePrimitive(vm.String("prototype")))
	if err != nil || prototype.Object == nil {
		t.Fatalf("Request.prototype = %v, %v", prototype, err)
	}
	owner := prototype.Object.(interface {
		OrdinaryOwnKeys() ([]vm.LiveValue, error)
	})
	keys, err := owner.OrdinaryOwnKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 19 { // 18 string names plus Symbol.toStringTag.
		t.Fatalf("Request.prototype own keys = %d, want 19", len(keys))
	}
	iframeRequest, err := fixtures.CleanWindow.Object.Get(vm.LivePrimitive(vm.String("Request")))
	if err != nil || iframeRequest.Object == nil {
		t.Fatalf("iframe Request global = %v, %v", iframeRequest, err)
	}
	iframePrototype, err := iframeRequest.Object.Get(vm.LivePrimitive(vm.String("prototype")))
	if err != nil || iframePrototype.Object == nil {
		t.Fatalf("iframe Request.prototype = %v, %v", iframePrototype, err)
	}
	iframeKeys, err := iframePrototype.Object.(interface {
		OrdinaryOwnKeys() ([]vm.LiveValue, error)
	}).OrdinaryOwnKeys()
	if err != nil || len(iframeKeys) != 19 {
		t.Fatalf("iframe Request.prototype own keys = %d, err=%v", len(iframeKeys), err)
	}
}
