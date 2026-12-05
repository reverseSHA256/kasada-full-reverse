package main

// alignLive904CleanRealm makes the Go second realm present the own-property
// surface the ORIGINAL engine's fresh realm presents: the same names, in the
// same own order, with the same descriptor flags, and nothing enumerable (the
// fresh realm has zero enumerable own globals, which is why a stub with two
// enumerable properties was reported by the program's own ltk/fif leak checks).
//
// Names the Go core realm already has keep their own implementations; names it
// lacks are declared existence-only, recording their own use, so a real call is
// a gap the step comparison exposes instead of silently faking it.
import (
	"fmt"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type live904RealmReport struct {
	Expected   int      `json:"expected"`
	Present    int      `json:"present"`
	Declared   []string `json:"declared"`
	Extra      []string `json:"extra_in_go"`
	Enumerable []string `json:"enumerable_in_go"`
	Ordered    bool     `json:"own_order_matches"`
	GoOrder    []string `json:"go_own_order"`
	Unordered  []string `json:"not_reordered"`
}

// allowed names the fresh realm does not have but a browser window does; both
// sides add them, so they are not a mismatch.
func alignLive904CleanRealm(clean *vm.LiveCoreRealm, record func(string, []vm.LiveValue), allowed map[string]bool, appended ...string) (*live904RealmReport, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	out := &live904RealmReport{Expected: len(live904RealmOwnOrder),
		Declared: []string{}, Extra: []string{}, Enumerable: []string{}}
	expected := map[string]live904RealmEntry{}
	for _, entry := range live904RealmEntries {
		expected[entry.Name] = entry
	}
	for _, entry := range live904RealmEntries {
		name := entry.Name
		present, err := clean.Global.Has(str(name))
		if err != nil {
			return nil, err
		}
		if present {
			out.Present++
			continue
		}
		var value vm.LiveValue
		switch entry.Kind {
		case "function":
			prototype, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: clean.ObjectPrototype}, clean.Coercion)
			if err != nil {
				return nil, err
			}
			f, err := clean.NativeFunction(entry.FuncName, float64(entry.Length), true,
				func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
					record("realm."+name, nil)
					return vm.LiveValue{}, clean.Coercion.TypeError(
						"declared existence-only second-realm global " + name + " was invoked")
				})
			if err != nil {
				return nil, err
			}
			if _, err = f.DefineOwnProperty(str("prototype"),
				vm.LiveProperty{Value: vm.LiveValue{Object: prototype}, Writable: true}); err != nil {
				return nil, err
			}
			value = vm.LiveValue{Object: f}
		case "object":
			o, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: clean.ObjectPrototype}, clean.Coercion)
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
		default:
			// number/undefined valued globals carry no behaviour to declare.
			value = vm.LivePrimitive(vm.Undefined())
		}
		if _, err = clean.Global.DefineOwnProperty(str(name), vm.LiveProperty{Value: value,
			Writable: entry.Writable, Enumerable: entry.Enumerable, Configurable: entry.Config}); err != nil {
			return nil, err
		}
		out.Declared = append(out.Declared, name)
	}
	// Own insertion order is observable. Reorder to the original fresh realm's
	// order, with the browser-only additions after it: their position in a real
	// browser window is not knowable without a browser, so appending is a
	// declared choice, recorded here rather than implied.
	order := append(append([]string{}, live904RealmOwnOrder...), appended...)
	missing, err := alignLive904ObjectOrder(clean, clean.Global, "realm", order)
	if err != nil {
		return out, err
	}
	out.Unordered = missing
	// NaN/Infinity/undefined are sealed by alignLiveIframeOwnOrder, after
	// they are moved to Chrome's positions (7-9 of the iframe list).
	keys, err := clean.Global.OrdinaryOwnKeys()
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		if key.Symbol != nil {
			continue
		}
		name := key.Primitive.Str
		out.GoOrder = append(out.GoOrder, name)
		if _, ok := expected[name]; !ok && !allowed[name] {
			out.Extra = append(out.Extra, name)
		}
		if _, enumerable, e := clean.Global.OrdinaryOwnEnumerable(key); e == nil && enumerable {
			out.Enumerable = append(out.Enumerable, name)
		}
	}
	out.Ordered = len(out.GoOrder) == len(order)
	if out.Ordered {
		for index, name := range order {
			if out.GoOrder[index] != name {
				out.Ordered = false
				break
			}
		}
	}
	if len(out.Extra) > 0 {
		return out, fmt.Errorf("Go second realm has %d own names the original fresh realm does not: %v",
			len(out.Extra), out.Extra)
	}
	return out, nil
}
