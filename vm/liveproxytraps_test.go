package vm

import (
	"strings"
	"testing"
)

// The Proxy trap sequence for Array.prototype.sort, against a real browser.
//
// A real Kasada /tl body contains Proxy TRAP LOGS as fingerprint rows: the
// program wraps an object in a Proxy and records which traps fire, in order.
// One stable row, captured from real Chrome 155 on sso.secureserver.net
// (evidence/2026-10-21/sso-live-vm/chrome-instrumented/plaintext.json), is the
// sequence for sorting a two-element proxy. Ours used to stop after the reads:
//
//	browser  g:sort,g:length,h:0,g:0,h:1,g:1,s:0,gpd:0,dfp:0,s:1,gpd:1,dfp:1
//	ours     g:sort,g:length,h:0,g:0,h:1,g:1
//
// Two defects produced that. LiveProxy embeds *LiveOrdinaryObject, so it
// satisfied LiveReceiverSetter by inheritance and sort's receiver-aware
// write-back wrote into the proxy's own storage without ever invoking the `set`
// trap. And the getOwnPropertyDescriptor/defineProperty traps were not
// implemented at all, so the re-entry a `set` trap causes when it forwards with
// the proxy as receiver logged nothing.
const liveBrowserSortTrapLog = "g:sort,g:length,h:0,g:0,h:1,g:1,s:0,gpd:0,dfp:0,s:1,gpd:1,dfp:1"

func TestProxySortTrapSequenceMatchesRealChrome(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	// Target: ["b","a"], so a default sort has to MOVE both elements and both
	// write-backs are observable.
	target, err := NewLiveArray(LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
	if err != nil {
		t.Fatal(err)
	}
	for index, value := range []string{"b", "a"} {
		if err = target.Set(str(FormatNumber(float64(index))), str(value)); err != nil {
			t.Fatal(err)
		}
	}
	log := []string{}
	keyText := func(v LiveValue) string {
		if v.Symbol != nil {
			return "Symbol(" + v.Symbol.Description() + ")"
		}
		text, convErr := r.Coercion.ToString(v)
		if convErr != nil {
			t.Fatal(convErr)
		}
		return text
	}
	handler, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		t.Fatal(err)
	}
	var proxy LiveValue
	install := func(name, tag string, length float64,
		body func(args []LiveValue) (LiveValue, error)) {
		fn, e := r.NativeFunction(name, length, false,
			func(_ LiveValue, args []LiveValue) (LiveValue, error) {
				log = append(log, tag+":"+keyText(liveArgument(args, 1)))
				return body(args)
			})
		if e != nil {
			t.Fatal(e)
		}
		if e = handler.Set(str(name), LiveValue{Object: fn}); e != nil {
			t.Fatal(e)
		}
	}
	install("get", "g", 3, func(args []LiveValue) (LiveValue, error) {
		return target.Get(liveArgument(args, 1))
	})
	install("has", "h", 2, func(args []LiveValue) (LiveValue, error) {
		present, e := target.Has(liveArgument(args, 1))
		return LivePrimitive(Bool(present)), e
	})
	// The `set` trap forwards with the PROXY as receiver, which is what makes
	// the gpd/dfp pair appear: OrdinarySetWithOwnDescriptor then consults the
	// receiver's own property and defines on it.
	install("set", "s", 4, func(args []LiveValue) (LiveValue, error) {
		ok, e := target.SetWithReceiver(liveArgument(args, 1), liveArgument(args, 2), proxy)
		return LivePrimitive(Bool(ok)), e
	})
	install("getOwnPropertyDescriptor", "gpd", 2, func(args []LiveValue) (LiveValue, error) {
		d, exists, e := liveOwnDescriptor(target, liveArgument(args, 1))
		if e != nil {
			return LiveValue{}, e
		}
		return r.propertyDescriptorValue(d, exists)
	})
	install("defineProperty", "dfp", 3, func(args []LiveValue) (LiveValue, error) {
		update, e := LiveToPropertyDescriptor(liveArgument(args, 2), r.Coercion)
		if e != nil {
			return LiveValue{}, e
		}
		ok, e := liveApplyPropertyUpdate(target, liveArgument(args, 1), update)
		return LivePrimitive(Bool(ok)), e
	})
	constructor, err := r.Global.Get(str("Proxy"))
	if err != nil {
		t.Fatal(err)
	}
	proxy, err = constructor.Object.(LiveConstructable).Construct(
		[]LiveValue{{Object: target}, {Object: handler}})
	if err != nil {
		t.Fatal(err)
	}
	// `proxy.sort()`: the get trap supplies Array.prototype.sort and the call
	// receiver is the proxy, exactly as the program does it.
	sort, err := proxy.Object.Get(str("sort"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = sort.Object.(LiveCallable).Call(proxy, nil); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(log, ","); got != liveBrowserSortTrapLog {
		t.Errorf("trap log\n got  %s\n want %s", got, liveBrowserSortTrapLog)
	}
}

func TestCallableProxyApplyAndSourceReflection(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	target, err := r.NativeFunction("named", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		return liveArgument(args, 0), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		t.Fatal(err)
	}
	var appliedThis LiveValue
	var appliedArgs LiveValue
	apply, err := r.NativeFunction("apply", 3, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		appliedThis = liveArgument(args, 1)
		appliedArgs = liveArgument(args, 2)
		return str("trapped"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = handler.Set(str("apply"), LiveValue{Object: apply}); err != nil {
		t.Fatal(err)
	}
	constructor, err := r.Global.Get(str("Proxy"))
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := constructor.Object.(LiveConstructable).Construct(
		[]LiveValue{{Object: target}, {Object: handler}})
	if err != nil {
		t.Fatal(err)
	}
	if !liveIsCallable(proxy) {
		t.Fatal("proxy over callable target is not callable")
	}
	receiver := str("receiver")
	got, err := proxy.Object.(LiveCallable).Call(receiver, []LiveValue{str("argument")})
	if err != nil {
		t.Fatal(err)
	}
	if got.Primitive.Str != "trapped" || appliedThis.Primitive.Str != "receiver" {
		t.Fatalf("apply result/receiver = %v / %v", got, appliedThis)
	}
	if appliedArgs.Object == nil {
		t.Fatal("apply trap received no argument array")
	}
	first, err := appliedArgs.Object.Get(str("0"))
	if err != nil || first.Primitive.Str != "argument" {
		t.Fatalf("apply arguments[0] = %v, %v", first, err)
	}
	toString, err := r.FunctionPrototype.Get(str("toString"))
	if err != nil {
		t.Fatal(err)
	}
	source, err := toString.Object.(LiveCallable).Call(proxy, nil)
	if err != nil {
		t.Fatal(err)
	}
	if source.Primitive.Str != "function () { [native code] }" {
		t.Fatalf("callable proxy source = %q", source.Primitive.Str)
	}
}

func TestProxyConstructPropagatesNewTargetThroughReflect(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	target, err := r.NativeFunction("Target", 0, true, func(LiveValue, []LiveValue) (LiveValue, error) {
		return LivePrimitive(Undefined()), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	target.construct = func([]LiveValue) (LiveValue, error) {
		object, e := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		return LiveValue{Object: object}, e
	}
	reflectValue, err := r.Global.Get(str("Reflect"))
	if err != nil {
		t.Fatal(err)
	}
	reflectConstruct, err := reflectValue.Object.Get(str("construct"))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		t.Fatal(err)
	}
	log := []string{}
	get, err := r.NativeFunction("get", 3, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		key, e := r.Coercion.ToString(liveArgument(args, 1))
		if e != nil {
			return LiveValue{}, e
		}
		log = append(log, "g:"+key)
		return target.Get(liveArgument(args, 1))
	})
	if err != nil {
		t.Fatal(err)
	}
	construct, err := r.NativeFunction("construct", 3, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		log = append(log, "c:")
		return reflectConstruct.Object.(LiveCallable).Call(reflectValue,
			[]LiveValue{liveArgument(args, 0), liveArgument(args, 1), liveArgument(args, 2)})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = handler.Set(str("get"), LiveValue{Object: get}); err != nil {
		t.Fatal(err)
	}
	if err = handler.Set(str("construct"), LiveValue{Object: construct}); err != nil {
		t.Fatal(err)
	}
	proxyConstructor, err := r.Global.Get(str("Proxy"))
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := proxyConstructor.Object.(LiveConstructable).Construct(
		[]LiveValue{{Object: target}, {Object: handler}})
	if err != nil {
		t.Fatal(err)
	}
	if !liveIsConstructor(proxy) {
		t.Fatal("proxy over constructor is not a constructor")
	}
	if _, err = proxy.Object.(LiveConstructable).Construct(nil); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(log, ","); got != "c:,g:prototype" {
		t.Fatalf("construct trap log = %q", got)
	}
}
