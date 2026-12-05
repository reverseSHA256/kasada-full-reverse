package main

// Globals the PAGE's own inline scripts created.
//
// The /fp document's first script is Akamai's marker,
// `<script>bazadebezolkohpepadr="1464865414"</script>`, which puts a global on
// window. The Kasada program enumerates window own names and reports the ones
// a clean iframe does not have, so a real browser body carries the row
// ["bazadebezolkohpepadr"] twice and ours carried nothing: our realm never
// executes the page's inline scripts.
//
// This is NOT a hardcoded constant. The name and value are read out of the
// /fp HTML the run itself fetched (vm.ParseFPDocument -> PageGlobals), so a
// delivery that carries a different marker gets that marker.
import (
	"strconv"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// livePageGlobals is set by the solver from the fetched /fp document. It
// follows liveProfileOverride's pattern: the research tree is serial, so a
// package variable is used rather than widening several call signatures.
var livePageGlobals []vm.FPGlobal

// installLivePageGlobals defines them. It must run AFTER
// alignLiveWindowToChrome, which drops every own name Chrome's measured list
// does not contain — a page global is exactly such a name, and the whole point
// is that it is present here and absent from the clean realm.
func installLivePageGlobals(r *vm.LiveCoreRealm) ([]string, error) {
	installed := []string{}
	for _, global := range livePageGlobals {
		key := vm.LivePrimitive(vm.String(global.Name))
		present, err := r.Global.Has(key)
		if err != nil {
			return installed, err
		}
		if present {
			// A page marker that collides with a real global is not a marker;
			// leaving the real one alone is the safe reading.
			continue
		}
		value := vm.LivePrimitive(vm.String(global.Value))
		if global.Numeric {
			if number, err := strconv.ParseFloat(global.Value, 64); err == nil {
				value = vm.LivePrimitive(vm.Number(number))
			}
		}
		if _, err = r.Global.DefineOwnProperty(key, vm.LiveProperty{
			Value: value, Writable: true, Enumerable: true, Configurable: true}); err != nil {
			return installed, err
		}
		installed = append(installed, global.Name)
	}
	return installed, nil
}

// repositionLivePageGlobals runs after the enumerable alignment, which hides
// every name missing from the measured (Twitch) list, page markers included.
// Chrome on sso enumerates `…, webkitResolveLocalFileSystemURL,
// bazadebezolkohpepadr, KPSDK` (decrypted real body, §11.71): the marker's
// inline script runs before the Kasada bootstrap creates KPSDK. So the marker
// is redefined enumerable and KPSDK is moved behind it.
func repositionLivePageGlobals(r *vm.LiveCoreRealm, names []string) error {
	if len(names) == 0 {
		return nil
	}
	kpsdk := vm.LivePrimitive(vm.String("KPSDK"))
	saved, hadKPSDK, err := r.Global.OwnProperty(kpsdk)
	if err != nil {
		return err
	}
	if hadKPSDK {
		if _, err = r.Global.Delete(kpsdk); err != nil {
			return err
		}
	}
	for _, name := range names {
		key := vm.LivePrimitive(vm.String(name))
		property, has, err := r.Global.OwnProperty(key)
		if err != nil || !has {
			continue
		}
		if _, err = r.Global.Delete(key); err != nil {
			return err
		}
		property.Enumerable = true
		if _, err = r.Global.DefineOwnProperty(key, property); err != nil {
			return err
		}
	}
	if hadKPSDK {
		_, err = r.Global.DefineOwnProperty(kpsdk, saved)
	}
	return err
}
