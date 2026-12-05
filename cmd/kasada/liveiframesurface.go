package main

// The program creates its own 0x0 iframe and runs collectors against that
// window. Chrome's iframe window has 1,235 own names (chromeIframeOwnOrder,
// measured); ours had the ~70 of Node's fresh realm plus a few browser names,
// so `PluginArray` and every other interface object read undefined there
// (decrypted real body rows 31/58: Chrome false, ours "not supported",
// step 347142, remaining.md §11.71). Missing NON-enumerable names are added
// here with Chrome's descriptor flags from chromeWindowShape; interface
// objects are constructors that throw Chrome's "Illegal constructor".
// Enumerable names are left to alignLiveRealmEnumerableGlobals.

import "github.com/reverseSHA256/kasada-full-reverse/vm"

func installLiveIframeChromeSurface(clean *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) ([]string, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	shape := map[string]chromeOwnEntry{}
	for _, e := range chromeWindowShape {
		shape[e.Name] = e
	}
	added := []string{}
	for _, name := range chromeIframeOwnOrder {
		e, known := shape[name]
		if !known || e.Enumerable || e.Accessor {
			continue
		}
		if present, err := clean.Global.Has(str(name)); err != nil || present {
			continue
		}
		var value vm.LiveValue
		switch e.Kind {
		case "function":
			fname, label := e.FuncName, name
			if fname == "" {
				fname = name
			}
			f, err := clean.NativeFunction(fname, float64(e.Length), true,
				func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
					record("realm."+label, nil)
					return vm.LiveValue{}, clean.Coercion.TypeError("Illegal constructor")
				})
			if err != nil {
				return added, err
			}
			prototype, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: clean.ObjectPrototype}, clean.Coercion)
			if err != nil {
				return added, err
			}
			if _, err = prototype.DefineOwnProperty(str("constructor"), vm.LiveProperty{Value: vm.LiveValue{Object: f}, Writable: true, Configurable: true}); err != nil {
				return added, err
			}
			if _, err = f.DefineOwnProperty(str("prototype"), vm.LiveProperty{Value: vm.LiveValue{Object: prototype}}); err != nil {
				return added, err
			}
			value = vm.LiveValue{Object: f}
		case "object":
			o, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: clean.ObjectPrototype}, clean.Coercion)
			if err != nil {
				return added, err
			}
			if e.Tag != "" {
				if _, err = o.DefineOwnProperty(vm.LiveToStringTagKey(), vm.LiveProperty{Value: str(e.Tag), Configurable: true}); err != nil {
					return added, err
				}
			}
			value = vm.LiveValue{Object: o}
		default:
			continue
		}
		if _, err := clean.Global.DefineOwnProperty(str(name), vm.LiveProperty{
			Value: value, Writable: e.Writable, Enumerable: false, Configurable: e.Config}); err != nil {
			return added, err
		}
		added = append(added, name)
	}
	return added, nil
}

// alignLiveIframeOwnOrder makes Object.getOwnPropertyNames(iframe window)
// equal Chrome's measured list (no-CDP oracle in a cross-site frame,
// evidence/2026-10-26/oracle/xframe-names: 1,235 names). Ours was 1,234 with a
// different order from index 24 on; Kasada reads the length, [4] and
// slice(-5)[4] (rows with "webkitSpeechRecognitionError" in Chrome). Missing
// offscreenBuffering is added as Chrome's accessor (true); every configurable
// name is then redefined in Chrome's order, which appends it.
func alignLiveIframeOwnOrder(clean *vm.LiveCoreRealm) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	if present, err := clean.Global.Has(str("offscreenBuffering")); err == nil && !present {
		getter, err := clean.NativeFunction("get offscreenBuffering", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			return vm.LivePrimitive(vm.Bool(true)), nil
		})
		if err != nil {
			return err
		}
		if _, err = clean.Global.DefineOwnProperty(str("offscreenBuffering"), vm.LiveProperty{
			Accessor: true, Getter: vm.LiveValue{Object: getter}, Configurable: true}); err != nil {
			return err
		}
	}
	owner, ok := vm.LiveObject(clean.Global).(interface {
		OwnProperty(vm.LiveValue) (vm.LiveProperty, bool, error)
		Delete(vm.LiveValue) (bool, error)
	})
	if !ok {
		return nil
	}
	for _, name := range chromeIframeOwnOrder {
		property, has, err := owner.OwnProperty(str(name))
		if err != nil || !has || !property.Configurable {
			continue
		}
		if _, err = owner.Delete(str(name)); err != nil {
			return err
		}
		if _, err = clean.Global.DefineOwnProperty(str(name), property); err != nil {
			return err
		}
	}
	return clean.SealGlobalValueProperties()
}
