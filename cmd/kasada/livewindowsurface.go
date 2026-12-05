package main

// Installs the window own-property surface Chrome reports, from the capture
// (chromeWindowShape: 982 own names, 224 of them enumerable, with each one's
// typeof and descriptor flags).
//
// The fixture declared only what the program had been observed to read, which
// left real gaps the program then tripped over one at a time — the latest being
// window.open, which the BrowserAutomationStudio detector reads as
// window.open.toString(). Installing the captured surface closes that whole
// class at once, and it also makes Object.keys(window) look like Chrome's
// instead of like a fixture, which is what the program's own ltk leak check
// reports on.
//
// Names an earlier fixture already installed for real are left alone: a
// declared stub must never shadow a working implementation. Function stubs
// RECORD and return undefined rather than throwing, because a browser's window
// methods do not throw when called; a stub that is actually used shows up in
// the recorded host events, and the step comparison shows it immediately.
import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveWindowSurfaceReport struct {
	Captured   int      `json:"captured"`
	Declared   int      `json:"declared"`
	Skipped    int      `json:"skipped_already_present"`
	Enumerable int      `json:"enumerable_declared"`
	Used       []string `json:"stubs_actually_called"`
}

// installBootstrapWindowSurface declares every captured own member of window
// that the realm does not already have.
func installBootstrapWindowSurface(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) (*liveWindowSurfaceReport, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	undef := vm.LivePrimitive(vm.Undefined())
	out := &liveWindowSurfaceReport{Captured: len(chromeWindowShape), Used: []string{}}
	used := map[string]bool{}
	for _, entry := range chromeWindowShape {
		name := entry.Name
		present, err := r.Global.Has(str(name))
		if err != nil {
			return nil, err
		}
		if present {
			out.Skipped++
			continue
		}
		var value vm.LiveValue
		switch entry.Kind {
		case "function":
			functionName := entry.FuncName
			if functionName == "" {
				functionName = name
			}
			f, err := r.NativeFunction(functionName, float64(entry.Length), true,
				func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
					if !used[name] {
						used[name] = true
					}
					record("window."+name, nil)
					return undef, nil
				})
			if err != nil {
				return nil, err
			}
			prototype, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			if err != nil {
				return nil, err
			}
			if _, err = f.DefineOwnProperty(str("prototype"),
				vm.LiveProperty{Value: vm.LiveValue{Object: prototype}, Writable: true}); err != nil {
				return nil, err
			}
			value = vm.LiveValue{Object: f}
		case "object":
			o, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			if err != nil {
				return nil, err
			}
			if entry.Tag != "" {
				if _, err = o.DefineOwnProperty(vm.LiveToStringTagKey(),
					vm.LiveProperty{Value: str(entry.Tag), Configurable: true}); err != nil {
					return nil, err
				}
			}
			value = vm.LiveValue{Object: o}
		case "number":
			value = vm.LivePrimitive(vm.Number(0))
		case "string":
			value = str("")
		case "boolean":
			value = vm.LivePrimitive(vm.Bool(false))
		default:
			value = undef
		}
		// A MEASURED value overrides the kind default.
		//
		// The `default` branch above assigned undefined to every
		// `accessor`-kind entry, which is 174 window properties. The /tl row
		// diff against a real browser body shows what that cost: the browser
		// emits booleans and small integers where we emit nothing, and sixteen
		// of our rows are `Cannot read properties of undefined` thrown by
		// reading a key off one of these. The placeholder 0/""/false for the
		// number/string/boolean kinds is overridden here too, because a
		// property whose real value is `true` was being answered `false`.
		if measured, ok := liveWindowMeasuredValue(r, name); ok {
			value = measured
		}
		// Created CONFIGURABLE even when Chrome's descriptor is not, and locked
		// afterwards by lockLiveWindowNonConfigurable.
		//
		// This is not a fidelity compromise, it is the only way to get the
		// ORDER right. Property order on an ordinary object is insertion order,
		// so the alignment passes position a name by deleting and redefining it
		// — which is impossible on a non-configurable property. `window.top` is
		// [LegacyUnforgeable] and non-configurable in Chrome, so creating it
		// that way here stranded it: every other name got moved to the end of
		// the insertion order and `top` stayed put, giving
		// `0, 1, 2, 3, top, window, self, …` where Chrome gives
		// `0, 1, 2, 3, window, self, …` with `top` in its proper place.
		//
		// So: position first, lock last. Doing it by flag rather than by
		// special-casing `top` means the next unforgeable name is handled too.
		if entry.Config {
			liveWindowLockAfterAlign[name] = false
		} else {
			liveWindowLockAfterAlign[name] = true
		}
		if _, err = r.Global.DefineOwnProperty(str(name), vm.LiveProperty{Value: value,
			Writable: entry.Writable, Enumerable: entry.Enumerable,
			Configurable: true}); err != nil {
			return nil, err
		}
		out.Declared++
		if entry.Enumerable {
			out.Enumerable++
		}
	}
	out.Used = liveWindowSurfaceUsed(used)
	return out, nil
}

func liveWindowSurfaceUsed(used map[string]bool) []string {
	names := make([]string, 0, len(used))
	for name := range used {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// bootstrapWindowSurfaceJS renders the Node side from the same table.
func bootstrapWindowSurfaceJS() string {
	var b strings.Builder
	b.WriteString("(function(){\nfunction rec(api,args){hostEvents.push({api:api,args:args||[]})}\n" +
		"function declare(name,kind,fname,flen,tag,enumerable,writable,configurable){\n" +
		" if(name in globalThis)return;\n" +
		" var value;\n" +
		" if(kind===\"function\"){value=function(){rec(\"window.\"+name,[]);return undefined};\n" +
		"  Object.defineProperty(value,\"name\",{value:fname||name,configurable:true});\n" +
		"  Object.defineProperty(value,\"length\",{value:flen,configurable:true});\n" +
		"  value.prototype={}}\n" +
		" else if(kind===\"object\"){value={};if(tag)value[Symbol.toStringTag]=tag}\n" +
		" else if(kind===\"number\")value=0;\n" +
		" else if(kind===\"string\")value=\"\";\n" +
		" else if(kind===\"boolean\")value=false;\n" +
		" else value=undefined;\n" +
		" Object.defineProperty(globalThis,name,{value:value,writable:writable," +
		"enumerable:enumerable,configurable:configurable})}\n")
	for _, entry := range chromeWindowShape {
		fmt.Fprintf(&b, "declare(%q,%q,%q,%d,%q,%t,%t,%t);\n",
			entry.Name, entry.Kind, entry.FuncName, entry.Length, entry.Tag,
			entry.Enumerable, entry.Writable, entry.Config)
	}
	b.WriteString("})();")
	return b.String()
}

// liveWindowMeasuredValue returns the measured value for a window property,
// and false when the property was not measured. Order matters: the
// self-references must be the realm's own global object rather than a copy,
// because the program compares `window === self` and a lookalike fails that.
func liveWindowMeasuredValue(r *vm.LiveCoreRealm, name string) (vm.LiveValue, bool) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	for _, self := range liveWindowSelfReferences {
		if self == name {
			return vm.LiveValue{Object: r.Global}, true
		}
	}
	// window.origin is the /fp page's origin (an about:blank iframe inherits
	// it); the measured table carried the sso value, wrong on twitch.
	if name == "origin" && liveFPSession != nil && liveFPSession.PageURL != "" {
		if u, err := url.Parse(liveFPSession.PageURL); err == nil && u.Host != "" {
			return str(u.Scheme + "://" + u.Host), true
		}
	}
	if value, ok := liveWindowPrimitiveValues[name]; ok {
		return value, true
	}
	for _, null := range liveWindowNullValued {
		if null == name {
			return vm.LivePrimitive(vm.Null()), true
		}
	}
	for _, handler := range liveWindowEventHandlerNames {
		if handler == name {
			return vm.LivePrimitive(vm.Null()), true
		}
	}
	if shape, ok := liveWindowHostObjects[name]; ok {
		object, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return vm.LiveValue{}, false
		}
		// The capture stores what Object.prototype.toString printed, e.g.
		// "[object CacheStorage]". Symbol.toStringTag holds the CLASS NAME, so
		// storing the printed form would make toString print
		// "[object [object CacheStorage]]".
		tag := strings.TrimSuffix(strings.TrimPrefix(shape[0], "[object "), "]")
		if _, err = object.DefineOwnProperty(vm.LiveToStringTagKey(),
			vm.LiveProperty{Value: str(tag), Configurable: true}); err != nil {
			return vm.LiveValue{}, false
		}
		return vm.LiveValue{Object: object}, true
	}
	return vm.LiveValue{}, false
}
