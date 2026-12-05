package main

// window.addEventListener / removeEventListener / dispatchEvent.
//
// The Chrome capture's for-in tail ends
// "… webkitResolveLocalFileSystemURL TEMPORARY PERSISTENT addEventListener
// dispatchEvent removeEventListener when", i.e. they reach the window through
// EventTarget.prototype in its chain. The fixture had none of them, so the
// program could not register a listener at all — and the live handshake shows
// the /fp document posting KPSDK:MC / KPSDK:MM / KPSDK:DONE to its parent,
// which is listener-driven work.
//
// This is a declared dispatcher, not a DOM event system: listeners are stored
// per type in registration order, dispatch calls them with one declared event
// object, and every call is recorded. No capture/bubble phases, no default
// actions and no event ordering across targets.
import (
	"errors"
	"fmt"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

const bootstrapEventTargetJS = `(function(){
var listeners={};
function key(t){return "on:"+String(t)}
function addEventListener(type,fn,opts){
 hostEvents.push({api:"window.addEventListener",args:[wire(String(type))]});
 if(typeof fn!=="function"&&(fn===null||typeof fn!=="object"))return undefined;
 var k=key(type);(listeners[k]=listeners[k]||[]).push(fn);return undefined}
function removeEventListener(type,fn){
 hostEvents.push({api:"window.removeEventListener",args:[wire(String(type))]});
 var k=key(type),a=listeners[k];
 if(a)for(var i=0;i<a.length;i++)if(a[i]===fn){a.splice(i,1);break}
 return undefined}
function dispatchEvent(event){
 var type=event&&event.type?String(event.type):"";
 hostEvents.push({api:"window.dispatchEvent",args:[wire(type)]});
 var a=listeners[key(type)]||[];
 for(var i=0;i<a.length;i++){
  var fn=a[i];
  try{typeof fn==="function"?fn.call(globalThis,event):fn.handleEvent&&fn.handleEvent(event)}
  catch(e){hostEvents.push({api:"window.listener.error",args:[wire(String(e))]})}}
 return true}
for (var pair of [["addEventListener",addEventListener],["dispatchEvent",dispatchEvent],
                  ["removeEventListener",removeEventListener]]) {
 Object.defineProperty(pair[1],"name",{value:pair[0],configurable:true});
 Object.defineProperty(globalThis,pair[0],{value:pair[1],writable:true,enumerable:true,configurable:true})}
})();`

// liveEventListeners is the Go side's registry, exposed so the runner can
// deliver a declared event.
type liveEventListeners struct {
	byType map[string][]vm.LiveValue
	order  []string
}

// installBootstrapEventTarget installs the three methods and returns the
// registry so a declared event can be dispatched from Go.
func installBootstrapEventTarget(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) (*liveEventListeners, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	undef := vm.LivePrimitive(vm.Undefined())
	out := &liveEventListeners{byType: map[string][]vm.LiveValue{}}
	text := func(v vm.LiveValue) (string, error) {
		if !liveDefinedValue(v) {
			return "undefined", nil
		}
		return r.Coercion.ToString(v)
	}
	arg := func(a []vm.LiveValue, i int) vm.LiveValue {
		if i < len(a) {
			return a[i]
		}
		return undef
	}
	add, err := r.NativeFunction("addEventListener", 2, false, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		kind, err := text(arg(a, 0))
		if err != nil {
			return vm.LiveValue{}, err
		}
		record("window.addEventListener", []vm.LiveValue{str(kind)})
		handler := arg(a, 1)
		if handler.Object == nil {
			return undef, nil
		}
		if _, seen := out.byType[kind]; !seen {
			out.order = append(out.order, kind)
		}
		out.byType[kind] = append(out.byType[kind], handler)
		return undef, nil
	})
	if err != nil {
		return nil, err
	}
	remove, err := r.NativeFunction("removeEventListener", 2, false, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		kind, err := text(arg(a, 0))
		if err != nil {
			return vm.LiveValue{}, err
		}
		record("window.removeEventListener", []vm.LiveValue{str(kind)})
		handler := arg(a, 1)
		list := out.byType[kind]
		for index, existing := range list {
			if existing.Object == handler.Object {
				out.byType[kind] = append(list[:index], list[index+1:]...)
				break
			}
		}
		return undef, nil
	})
	if err != nil {
		return nil, err
	}
	dispatch, err := r.NativeFunction("dispatchEvent", 1, false, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		event := arg(a, 0)
		kind := ""
		if event.Object != nil {
			value, err := event.Object.Get(str("type"))
			if err != nil {
				return vm.LiveValue{}, err
			}
			if kind, err = text(value); err != nil {
				return vm.LiveValue{}, err
			}
		}
		record("window.dispatchEvent", []vm.LiveValue{str(kind)})
		for _, handler := range append([]vm.LiveValue{}, out.byType[kind]...) {
			callable, ok := handler.Object.(vm.LiveCallable)
			if !ok {
				continue
			}
			if _, err := callable.Call(vm.LiveValue{Object: r.Global}, []vm.LiveValue{event}); err != nil {
				var thrown *vm.LiveThrown
				if !errors.As(err, &thrown) {
					return vm.LiveValue{}, err
				}
				record("window.listener.error", []vm.LiveValue{str("throw")})
			}
		}
		return vm.LivePrimitive(vm.Bool(true)), nil
	})
	if err != nil {
		return nil, err
	}
	// These go on a real PROTOTYPE CHAIN, not on the global.
	//
	// The note that used to stand here said Chrome reports them as "enumerable
	// own-chain members" and that "the fixture keeps one realm, so they go on
	// the global". The second half was a shortcut and it was wrong in a way
	// that showed up twice:
	//
	//  - MEASURED on real Chrome 155, `addEventListener`, `dispatchEvent`,
	//    `removeEventListener` and `when` are own properties of
	//    **EventTarget.prototype**, and `TEMPORARY`/`PERSISTENT` of
	//    **Window.prototype**. The chain is
	//    Window -> EventTarget -> EventTarget -> Object. None of the six is an
	//    own property of window: `Object.keys(window)` ends at `KPSDK`.
	//  - Because they were own properties here, `alignLiveWindowToChrome`
	//    removed them again as "not in Chrome" (visible in every run as
	//    `window_align.removed_not_in_chrome`), which left the global without
	//    them at all. `for...in` over our global then yielded 242 names where
	//    Chrome yields 247 — and the SDK's `ltk` check reads the LAST TEN of
	//    exactly that list, so the tail it saw could not match.
	//
	// Installed on the chain, they are inherited rather than own, survive the
	// own-name alignment, and appear in `for...in` in Chrome's position.
	eventTargetProto, err := vm.NewLiveOrdinaryObject(
		vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return nil, err
	}
	// Share this identity with other EventTarget-derived host objects instead
	// of leaving the global constructor attached to its inventory placeholder.
	// Preserve that constructor property's flags; this changes its value only.
	eventTarget, err := r.Global.Get(str("EventTarget"))
	if err != nil {
		return nil, err
	}
	if ctor, ok := eventTarget.Object.(vm.LiveOwnPropertyObject); ok {
		property, present, e := ctor.OwnProperty(str("prototype"))
		if e != nil {
			return nil, e
		}
		if !present {
			property = vm.LiveProperty{Writable: true}
		}
		property.Value = vm.LiveValue{Object: eventTargetProto}
		if accepted, e := ctor.DefineOwnProperty(str("prototype"), property); e != nil || !accepted {
			return nil, fmt.Errorf("EventTarget prototype identity was refused: %v", e)
		}
	}
	for _, entry := range []struct {
		name  string
		value *vm.LiveFunction
	}{{"addEventListener", add}, {"dispatchEvent", dispatch}, {"removeEventListener", remove}} {
		if _, err = eventTargetProto.DefineOwnProperty(str(entry.name), vm.LiveProperty{
			Value: vm.LiveValue{Object: entry.value}, Writable: true,
			Enumerable: true, Configurable: true}); err != nil {
			return nil, err
		}
	}
	// `when` is an EventTarget member in Chrome 155 and is enumerable, so it
	// takes its place in the chain. It is a declared placeholder: no decoded
	// check has been observed calling it, only enumerating it.
	if _, err = eventTargetProto.DefineOwnProperty(str("when"), vm.LiveProperty{
		Value: vm.LivePrimitive(vm.Undefined()), Writable: true,
		Enumerable: true, Configurable: true}); err != nil {
		return nil, err
	}
	if eventTarget.Object != nil {
		if _, err = eventTargetProto.DefineOwnProperty(str("constructor"), vm.LiveProperty{
			Value: eventTarget, Writable: true, Configurable: true}); err != nil {
			return nil, err
		}
	}
	windowProto, err := vm.NewLiveOrdinaryObject(
		vm.LiveValue{Object: eventTargetProto}, r.Coercion)
	if err != nil {
		return nil, err
	}
	// TEMPORARY 0 and PERSISTENT 1, measured on Window.prototype.
	for _, entry := range []struct {
		name  string
		value float64
	}{{"TEMPORARY", 0}, {"PERSISTENT", 1}} {
		if _, err = windowProto.DefineOwnProperty(str(entry.name), vm.LiveProperty{
			Value: vm.LivePrimitive(vm.Number(entry.value)), Writable: false,
			Enumerable: true, Configurable: false}); err != nil {
			return nil, err
		}
	}
	// The boolean matters: SetPrototypeOf returns false when the target refuses,
	// and swallowing it would leave the chain unset with no error — which is
	// precisely how the first attempt at this silently did nothing.
	set, err := r.Global.SetPrototypeOf(vm.LiveValue{Object: windowProto})
	if err != nil {
		return nil, err
	}
	if !set {
		return nil, fmt.Errorf("the realm global refused a Window.prototype chain, so the " +
			"six inherited for-in names cannot be supplied by a prototype")
	}
	return out, nil
}

// Registered reports which event types the program listened for, so the run
// says plainly whether the handshake the live capture shows is reachable.
func (l *liveEventListeners) Registered() []string {
	out := []string{}
	for _, kind := range l.order {
		out = append(out, fmt.Sprintf("%s=%d", kind, len(l.byType[kind])))
	}
	return out
}

// liveListenerReport names the event types the program registered for, or says
// the fixture set is absent.
func liveListenerReport(fixtures *live904Fixtures) []string {
	if fixtures == nil || fixtures.Listeners == nil {
		return nil
	}
	return fixtures.Listeners.Registered()
}
