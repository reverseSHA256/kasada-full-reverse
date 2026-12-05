package main

// The /fp document is an iframe inside the site page, and Kasada's collectors
// read that framing (decrypted real Chrome body, remaining.md §11.71):
//
//   - document.referrer is the embedding page's full URL (same-origin, so the
//     default strict-origin-when-cross-origin policy sends it whole) — row 273.
//   - location.ancestorOrigins lists the embedding origin — row 353. Ours was
//     undefined, read at step 115733.
//   - Object.keys(document) is ["location"] in Chrome: every other member is
//     an accessor or method on Document.prototype. Our fixture made them all
//     own, and the program joins that key list into several rows.

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strconv"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveParentURL is the embedding page's URL: the solver's configured page,
// or the "page" step of a replayed acquisition.
var liveParentURL string

// liveParentURLFromAcquisition reads the page step URL from solve.json.
func liveParentURLFromAcquisition(dir string) string {
	raw, err := os.ReadFile(filepath.Join(dir, "solve.json"))
	if err != nil {
		return ""
	}
	var acquisition struct {
		Steps []struct{ Name, URL string }
	}
	if json.Unmarshal(raw, &acquisition) != nil {
		return ""
	}
	for _, step := range acquisition.Steps {
		if step.Name == "page" {
			return step.URL
		}
	}
	return ""
}

func installLiveFrameContext(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	documentValue, err := r.Global.Get(str("document"))
	if err != nil || documentValue.Object == nil {
		return err
	}
	document, ok := documentValue.Object.(*vm.LiveOrdinaryObject)
	if !ok {
		return nil
	}
	if liveParentURL != "" {
		if err = document.Set(str("referrer"), str(liveParentURL)); err != nil {
			return err
		}
	}
	// Move every own member except location onto a prototype inserted above
	// document, keeping order and attributes.
	keys, err := document.OrdinaryOwnKeys()
	if err != nil {
		return err
	}
	parent, err := document.GetPrototypeOf()
	if err != nil {
		return err
	}
	proto, err := vm.NewLiveOrdinaryObject(parent, r.Coercion)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if key.Object == nil && key.Symbol == nil && key.Primitive.Str == "location" {
			continue
		}
		property, has, err := document.OwnProperty(key)
		if err != nil || !has {
			continue
		}
		if _, err = proto.DefineOwnProperty(key, property); err != nil {
			return err
		}
		if _, err = document.Delete(key); err != nil {
			return err
		}
	}
	if _, err = document.SetPrototypeOf(vm.LiveValue{Object: proto}); err != nil {
		return err
	}
	// parent.document: the same-origin embedding page's document. Its
	// hasFocus() is true (the visible tab), unlike the hidden /fp frame's
	// (real body row 314).
	crossOrigin, ownOrigin := liveFrameCrossOrigin(r)
	if crossOrigin {
		if err = installLiveCrossOriginParent(r, record, ownOrigin); err != nil {
			return err
		}
	}
	// A same-origin embedding (sso) is not blocked by Permissions Policy:
	// fullscreen, bluetooth and push answer as real Chrome does there
	// (livesameoriginframe.go).
	if liveParentURL != "" && !crossOrigin && liveSameOriginFrameProbes {
		if err = installLiveSameOriginFrame(r, proto); err != nil {
			return err
		}
	}
	if parentValue, err := r.Global.Get(str("parent")); !crossOrigin && err == nil && parentValue.Object != nil && parentValue.Object != vm.LiveObject(r.Global) {
		// Whatever is there (the /fp document itself was reachable as
		// parent.document) is replaced: the embedding page is a different
		// document.
		{
			parentDocument, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			if err != nil {
				return err
			}
			hasFocus, err := r.NativeFunction("hasFocus", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record("parent.document.hasFocus", nil)
				return vm.LivePrimitive(vm.Bool(true)), nil
			})
			if err != nil {
				return err
			}
			for _, kv := range []struct {
				k string
				v vm.LiveValue
			}{{"hasFocus", vm.LiveValue{Object: hasFocus}}, {"visibilityState", str("visible")},
				{"hidden", vm.LivePrimitive(vm.Bool(false))}, {"URL", str(liveParentURL)}} {
				if err = parentDocument.Set(str(kv.k), kv.v); err != nil {
					return err
				}
			}
			if err = parentValue.Object.Set(str("document"), vm.LiveValue{Object: parentDocument}); err != nil {
				return err
			}
		}
	}
	// location.ancestorOrigins: a DOMStringList of the embedding origins.
	if liveParentURL == "" {
		return nil
	}
	parentURL, err := url.Parse(liveParentURL)
	if err != nil || parentURL.Host == "" {
		return nil
	}
	origin := parentURL.Scheme + "://" + parentURL.Host
	locationValue, err := r.Global.Get(str("location"))
	if err != nil || locationValue.Object == nil {
		return err
	}
	list, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	if err = list.Set(str("0"), str(origin)); err != nil {
		return err
	}
	if _, err = list.DefineOwnProperty(str("length"), vm.LiveProperty{Value: vm.LivePrimitive(vm.Number(1))}); err != nil {
		return err
	}
	for name, body := range map[string]func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error){
		"item": func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			if len(a) > 0 {
				if n, e := r.Coercion.ToNumber(a[0]); e == nil && int(n) == 0 {
					return str(origin), nil
				}
			}
			return vm.LivePrimitive(vm.Null()), nil
		},
		"contains": func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			s := ""
			if len(a) > 0 {
				s, _ = r.Coercion.ToString(a[0])
			}
			return vm.LivePrimitive(vm.Bool(s == origin)), nil
		},
	} {
		f, err := r.NativeFunction(name, 1, false, body)
		if err != nil {
			return err
		}
		if _, err = list.DefineOwnProperty(str(name), vm.LiveProperty{Value: vm.LiveValue{Object: f}, Writable: true, Configurable: true}); err != nil {
			return err
		}
	}
	// DOMStringList is iterable ([...location.ancestorOrigins] in the program).
	values, err := r.ArrayPrototype.Get(vm.LiveIteratorKey())
	if err != nil {
		return err
	}
	if _, err = list.DefineOwnProperty(vm.LiveIteratorKey(), vm.LiveProperty{Value: values, Writable: true, Configurable: true}); err != nil {
		return err
	}
	getter, err := r.NativeFunction("get ancestorOrigins", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		record("location.ancestorOrigins", nil)
		return vm.LiveValue{Object: list}, nil
	})
	if err != nil {
		return err
	}
	if owner, ok := locationValue.Object.(*vm.LiveOrdinaryObject); ok {
		_, err = owner.DefineOwnProperty(str("ancestorOrigins"), vm.LiveProperty{
			Accessor: true, Getter: vm.LiveValue{Object: getter}, Enumerable: true, Configurable: true})
	}
	return err
}

// liveFrameCrossOrigin reports whether the embedding page is another origin
// than this /fp document (twitch: www.twitch.tv embeds k.twitchcdn.net).
func liveFrameCrossOrigin(r *vm.LiveCoreRealm) (bool, string) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	if liveParentURL == "" {
		return false, ""
	}
	parentURL, err := url.Parse(liveParentURL)
	if err != nil || parentURL.Host == "" {
		return false, ""
	}
	loc, err := r.Global.Get(str("location"))
	if err != nil || loc.Object == nil {
		return false, ""
	}
	origin, err := loc.Object.Get(str("origin"))
	if err != nil || origin.Object != nil {
		return false, ""
	}
	own := origin.Primitive.Str
	return own != "" && own != parentURL.Scheme+"://"+parentURL.Host, own
}

// installLiveCrossOriginParent makes parent and top a cross-origin
// WindowProxy, as real Chrome gives the twitch /fp iframe (decrypted real
// body, 2026-10-26): reading parent.document, or top/parent.location.origin,
// throws a SecurityError DOMException, which the collectors record as
// "Err:SecurityError" or null. postMessage stays callable.
func installLiveCrossOriginParent(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue), ownOrigin string) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	blocked := func(property, iface string) error {
		return liveDOMExceptionError(r, "SecurityError", "Failed to read a named property '"+property+
			"' from '"+iface+"': Blocked a frame with origin \""+ownOrigin+"\" from accessing a cross-origin frame.")
	}
	thrower := func(property, iface string) (vm.LiveValue, error) {
		fn, err := r.NativeFunction("get "+property, 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("crossorigin."+iface+"."+property, nil)
			return vm.LiveValue{}, blocked(property, iface)
		})
		return vm.LiveValue{Object: fn}, err
	}
	location, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	for _, name := range []string{"href", "origin", "protocol", "host", "hostname", "port", "pathname", "search", "hash", "ancestorOrigins"} {
		getter, err := thrower(name, "Location")
		if err != nil {
			return err
		}
		if _, err = location.DefineOwnProperty(str(name), vm.LiveProperty{Accessor: true, Getter: getter, Configurable: true}); err != nil {
			return err
		}
	}
	parentValue, err := r.Global.Get(str("parent"))
	if err != nil {
		return err
	}
	parent, ok := parentValue.Object.(*vm.LiveOrdinaryObject)
	if !ok || parentValue.Object == vm.LiveObject(r.Global) {
		return nil
	}
	for _, name := range []string{"document", "localStorage", "sessionStorage", "navigator", "origin", "name", "frameElement"} {
		getter, err := thrower(name, "Window")
		if err != nil {
			return err
		}
		_, _ = parent.Delete(str(name))
		if _, err = parent.DefineOwnProperty(str(name), vm.LiveProperty{Accessor: true, Getter: getter, Configurable: true}); err != nil {
			return err
		}
	}
	_, _ = parent.Delete(str("location"))
	if _, err = parent.DefineOwnProperty(str("location"), vm.LiveProperty{Value: vm.LiveValue{Object: location}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	for _, self := range []string{"parent", "top", "window", "self"} {
		if err = parent.Set(str(self), vm.LiveValue{Object: parent}); err != nil {
			return err
		}
	}
	// Every other name throws, as real Chrome does for parent.foo (no-CDP
	// oracle, evidence/2026-10-26/oracle/xframe): a Proxy whose get trap
	// allows only the cross-origin WindowProxy members.
	allowed := map[string]bool{"location": true, "postMessage": true, "closed": true, "length": true,
		"frames": true, "opener": true, "parent": true, "top": true, "self": true, "window": true,
		"close": true, "focus": true, "blur": true, "then": true}
	handler, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	var proxy vm.LiveObject
	get, err := r.NativeFunction("get", 3, false, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		if len(a) < 2 {
			return vm.LivePrimitive(vm.Undefined()), nil
		}
		key := a[1]
		if key.Object != nil || key.Primitive.Kind != vm.KindString {
			return vm.LivePrimitive(vm.Undefined()), nil
		}
		name := key.Primitive.Str
		if _, numErr := strconv.Atoi(name); numErr == nil {
			return vm.LivePrimitive(vm.Undefined()), nil
		}
		if !allowed[name] {
			record("crossorigin.Window."+name, nil)
			return vm.LiveValue{}, blocked(name, "Window")
		}
		switch name {
		case "parent", "top", "self", "window", "frames":
			return vm.LiveValue{Object: proxy}, nil
		case "length":
			return vm.LivePrimitive(vm.Number(1)), nil
		case "closed":
			return vm.LivePrimitive(vm.Bool(false)), nil
		case "opener":
			return vm.LivePrimitive(vm.Null()), nil
		}
		return parent.Get(key)
	})
	if err != nil {
		return err
	}
	if err = handler.Set(str("get"), vm.LiveValue{Object: get}); err != nil {
		return err
	}
	if proxy, err = r.NewProxy(parent, handler); err != nil {
		return err
	}
	if err = r.Global.Set(str("parent"), vm.LiveValue{Object: proxy}); err != nil {
		return err
	}
	// The twitch page is the top-level browsing context.
	_, _ = r.Global.Delete(str("top"))
	_, err = r.Global.DefineOwnProperty(str("top"), vm.LiveProperty{Value: vm.LiveValue{Object: proxy}, Writable: true, Enumerable: true, Configurable: true})
	return err
}
