package main

// WebIDL dictionary conversion reads every member of the init dictionary, in
// lexicographic order within each inherited level, before anything else. The
// live program hands Proxies to fetch, Request and InputEvent and records the
// reads; the decrypted real Chrome body carries those logs (rows 30, 259, 298,
// remaining.md §11.71). The member lists are exactly those rows.

import (
	"errors"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

var (
	liveRequestInitMembers = []string{"adAuctionHeaders", "body", "cache", "credentials",
		"duplex", "headers", "integrity", "keepalive", "method", "mode", "priority",
		"privateToken", "redirect", "referrer", "referrerPolicy", "signal", "targetAddressSpace"}
	liveInputEventInitMembers = []string{"bubbles", "cancelable", "composed", // EventInit
		"detail", "sourceCapabilities", "view", // UIEventInit
		"data", "dataTransfer", "inputType", "isComposing", "targetRanges"} // InputEventInit
)

// liveReadDictionary performs the observable part of dictionary conversion:
// undefined/null is an empty dictionary, another primitive is a TypeError.
func liveReadDictionary(r *vm.LiveCoreRealm, value vm.LiveValue, context string, members []string) error {
	if value.Object == nil {
		if value.Symbol == nil && (value.Primitive.Kind == vm.KindUndefined || value.Primitive.Kind == vm.KindNull) {
			return nil
		}
		return r.Coercion.TypeError(context + ": The provided value is not of type '" + "Dictionary" + "'.")
	}
	for _, m := range members {
		if _, err := value.Object.Get(vm.LivePrimitive(vm.String(m))); err != nil {
			return err
		}
	}
	return nil
}

func installLiveWebIDLInits(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	arg := func(a []vm.LiveValue, i int) vm.LiveValue {
		if i < len(a) {
			return a[i]
		}
		return vm.LivePrimitive(vm.Undefined())
	}
	define := func(name string, f *vm.LiveFunction) error {
		property, has, err := r.Global.OwnProperty(str(name))
		if err != nil {
			return err
		}
		if !has {
			property = vm.LiveProperty{Writable: true, Configurable: true}
		}
		property.Value = vm.LiveValue{Object: f}
		_, err = r.Global.DefineOwnProperty(str(name), property)
		return err
	}
	// fetch(input, init): RequestInit is converted before the request starts,
	// so a scheme fetch refuses (ftp:) still logs every member.
	if previous, err := r.Global.Get(str("fetch")); err == nil && previous.Object != nil {
		inner := previous
		f, err := r.NativeFunction("fetch", 1, false, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			if err := liveReadDictionary(r, arg(a, 1), "Failed to execute 'fetch' on 'Window'", liveRequestInitMembers); err != nil {
				var thrown *vm.LiveThrown
				if errors.As(err, &thrown) {
					return r.RejectedPromise(thrown.Value)
				}
				return vm.LiveValue{}, err
			}
			return inner.Object.(vm.LiveCallable).Call(this, a)
		})
		if err != nil {
			return err
		}
		if err = define("fetch", f); err != nil {
			return err
		}
	}
	// new Request(input, init).
	request, err := r.NativeFunction("Request", 1, true, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		input, err := r.Coercion.ToString(arg(a, 0))
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = liveReadDictionary(r, arg(a, 1), "Failed to construct 'Request'", liveRequestInitMembers); err != nil {
			return vm.LiveValue{}, err
		}
		record("Request", []vm.LiveValue{str(input)})
		if o, ok := this.Object.(*vm.LiveOrdinaryObject); ok {
			_ = o.Set(str("url"), str(input))
			_ = o.Set(str("method"), str("GET"))
		}
		return this, nil
	})
	if err != nil {
		return err
	}
	if err = liveCopyPrototype(r, "Request", request); err != nil {
		return err
	}
	if err = define("Request", request); err != nil {
		return err
	}
	// new InputEvent(type, init).
	inputEvent, err := r.NativeFunction("InputEvent", 1, true, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		if len(a) == 0 {
			return vm.LiveValue{}, r.Coercion.TypeError("Failed to construct 'InputEvent': 1 argument required, but only 0 present.")
		}
		kind, err := r.Coercion.ToString(a[0])
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = liveReadDictionary(r, arg(a, 1), "Failed to construct 'InputEvent'", liveInputEventInitMembers); err != nil {
			return vm.LiveValue{}, err
		}
		record("InputEvent", []vm.LiveValue{str(kind)})
		if o, ok := this.Object.(*vm.LiveOrdinaryObject); ok {
			_ = o.Set(str("type"), str(kind))
		}
		return this, nil
	})
	if err != nil {
		return err
	}
	if err = liveCopyPrototype(r, "InputEvent", inputEvent); err != nil {
		return err
	}
	return define("InputEvent", inputEvent)
}

// liveCopyPrototype keeps the existing global's prototype object (and so its
// measured member names) on the replacement constructor.
func liveCopyPrototype(r *vm.LiveCoreRealm, name string, f *vm.LiveFunction) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	prototype := vm.LiveValue{}
	if previous, err := r.Global.Get(str(name)); err == nil && previous.Object != nil {
		prototype, _ = previous.Object.Get(str("prototype"))
	}
	if prototype.Object == nil {
		o, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return err
		}
		prototype = vm.LiveValue{Object: o}
	}
	_, err := f.DefineOwnProperty(str("prototype"), vm.LiveProperty{Value: prototype})
	return err
}
