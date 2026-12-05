package main

// `window.open` on the SECOND (iframe) realm.
//
// READ FROM OPERANDS, not inferred. The SDK's `bas` check — it looks for
// BrowserAutomationStudio by reading `open.toString()` and searching it for
// `BrowserAutomationStudio_Sleep` — builds a two-entry bag of realms and walks
// it. From the current run's own trace:
//
//	step 104531  bag["w"] = <page window>
//	step 104534  bag["i"] = <iframe contentWindow>
//	step 104545  list.length = 2                 -> ["w", "i"]
//	step 104557  bag["w"].open -> object,    .toString -> "function open() { [native code] }"
//	step 104584  bag["i"].open -> UNDEFINED, .toString -> TypeError
//
// So the page realm answers and the iframe realm does not, and the resulting
// `TypeError: Cannot read properties of undefined (reading 'toString')` is one
// of exactly three checks our run reports through its own error channel
// (remaining.md §7i.2, §7l). The cause is structural: the window surface
// (`installBootstrapWindowSurface`) is installed on the MAIN realm only, so
// every window-only member it declares is absent from the second realm.
//
// Chrome's side is MEASURED, not assumed: `open` is in the real-Chrome window
// name tables in livechromedata.go, with the descriptor
// {FuncName: "open", Length: 0, Enumerable: true, Writable: true,
// Config: true}. Those exact values are used here and asserted by the test.
//
// Behaviour on CALL matches the page realm rather than inventing one: the
// window-surface stubs record the call and return `undefined`
// (livewindowsurface.go), they do not throw. What a real `window.open()`
// RETURNS from this realm is not measured — a browser gives a Window or null
// depending on the popup blocker — and nothing observed calls it, so recording
// the call and returning undefined keeps the two realms consistent without
// fabricating a Window.
import (
	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveIframeOpenLength is Chrome's measured `window.open.length`.
const liveIframeOpenLength = 0

// installLiveIframeWindowOpen declares `open` on a realm's global with
// Chrome's measured descriptor.
func installLiveIframeWindowOpen(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	f, err := r.NativeFunction("open", liveIframeOpenLength, true,
		func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("window.open", nil)
			return vm.LivePrimitive(vm.Undefined()), nil
		})
	if err != nil {
		return err
	}
	// A constructible native function carries a prototype object, as the
	// window-surface stubs do, so the shape matches the page realm's.
	prototype, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	if _, err = f.DefineOwnProperty(vm.LivePrimitive(vm.String("prototype")),
		vm.LiveProperty{Value: vm.LiveValue{Object: prototype}, Writable: true}); err != nil {
		return err
	}
	// Enumerable, because the SDK's `ltk` check reads the enumerable own-name
	// list of BOTH realms and compares them.
	_, err = r.Global.DefineOwnProperty(vm.LivePrimitive(vm.String("open")),
		vm.LiveProperty{Value: vm.LiveValue{Object: f},
			Writable: true, Enumerable: true, Configurable: true})
	return err
}
