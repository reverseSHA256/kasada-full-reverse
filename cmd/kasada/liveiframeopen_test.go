package main

// `window.open` must exist on the SECOND realm.
//
// This is not a guess about what an iframe carries. The receiver was read from
// operands in the current run's own trace (remaining.md §7i.3, §7l): the SDK's
// `bas` check — BrowserAutomationStudio detection — builds a two-entry bag and
// walks it,
//
//	step 104531  bag["w"] = <page window>
//	step 104534  bag["i"] = <iframe contentWindow>
//	step 104545  list.length = 2            -> ["w", "i"]
//	step 104557  bag["w"].open  -> object,    .toString -> "function open() { [native code] }"
//	step 104584  bag["i"].open  -> UNDEFINED, .toString -> TypeError
//
// So the throw `TypeError: Cannot read properties of undefined (reading
// 'toString')` is the iframe realm having no `open` where the page realm has
// one, and `bas` is one of the three checks our run reports through its own
// error channel (§7i.2).
//
// The Chrome side is measured, not assumed: `open` appears in the real-Chrome
// window name tables in livechromedata.go, whose measured descriptor is
// {FuncName: "open", Length: 0, Enumerable: true, Writable: true, Config:
// true}. Those are the values asserted below.
import (
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestIframeRealmCarriesWindowOpen(t *testing.T) {
	realm, err := vm.NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	events := []string{}
	record := func(name string, _ []vm.LiveValue) { events = append(events, name) }
	if err = installLiveIframeWindowOpen(realm, record); err != nil {
		t.Fatal(err)
	}
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }

	value, err := realm.Global.Get(str("open"))
	if err != nil {
		t.Fatal(err)
	}
	if value.Object == nil {
		t.Fatal("the realm has no window.open")
	}
	if _, callable := value.Object.(vm.LiveCallable); !callable {
		t.Fatalf("window.open is %T and not callable", value.Object)
	}

	// Chrome's measured descriptor.
	for _, c := range []struct {
		key  string
		want any
	}{{key: "name", want: "open"}, {key: "length", want: 0.0}} {
		got, err := value.Object.Get(str(c.key))
		if err != nil {
			t.Fatal(err)
		}
		switch want := c.want.(type) {
		case string:
			if got.Primitive.Str != want {
				t.Errorf("open.%s is %q, want %q", c.key, got.Primitive.Str, want)
			}
		case float64:
			if got.Primitive.Num != want {
				t.Errorf("open.%s is %v, want %v", c.key, got.Primitive.Num, want)
			}
		}
	}
	// The check that threw does exactly this, so it is asserted directly: read
	// `open`, then call toString on it, and require browser-faithful native
	// source rather than the fixture's own JavaScript.
	toString, err := realm.FunctionPrototype.Get(str("toString"))
	if err != nil {
		t.Fatal(err)
	}
	toStringCallable, ok := toString.Object.(vm.LiveCallable)
	if !ok {
		t.Fatal("Function.prototype.toString is not callable")
	}
	source, err := toStringCallable.Call(value, nil)
	if err != nil {
		t.Fatalf("Function.prototype.toString on open: %v", err)
	}
	if source.Primitive.Str != "function open() { [native code] }" {
		t.Errorf("open.toString() is %q, want browser-faithful native source", source.Primitive.Str)
	}

	// Calling it must be RECORDED, so a real call shows up as a host event
	// instead of passing silently, and must not throw — the page realm's own
	// window-surface stubs return undefined rather than throwing
	// (livewindowsurface.go), and the two realms must agree.
	openCallable, ok := value.Object.(vm.LiveCallable)
	if !ok {
		t.Fatal("window.open is not callable")
	}
	result, err := openCallable.Call(vm.LiveValue{Object: realm.Global}, nil)
	if err != nil {
		t.Fatalf("calling open threw: %v", err)
	}
	if result.Object != nil || result.Primitive.Kind != vm.KindUndefined {
		t.Errorf("open() returned %v, want undefined", result)
	}
	if len(events) != 1 || events[0] != "window.open" {
		t.Errorf("host events are %v, want exactly [window.open]", events)
	}
}
