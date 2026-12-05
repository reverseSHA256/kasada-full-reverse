package main

// speechSynthesis and navigator.keyboard.
//
// Both were absent, and their absence was fatal rather than cosmetic. The Node
// oracle running the ORIGINAL 904 program on our fixture died with
//
//	unhandled rejection: TypeError: Cannot read properties of undefined
//	(reading '<28-character metadata key>')
//
// which is the VM applying a call on an undefined target. The same site fires
// in the Go run (`liveapply.go:110`). Attributing it to the member chain the
// program walked named `speechSynthesis` -> `getVoices` and
// `navigator.keyboard` -> `getLayoutMap`.
//
// The differential matters here: because BOTH engines break at the same place
// on the same fixture, this is a FIXTURE gap, not a Go VM defect. That is the
// first time this session's barrier has been attributed that way rather than
// guessed at.
//
// The answers are measured platform fingerprints (see livespeechdata.go): 199
// voices from this machine's macOS inventory, and a 48-entry keyboard layout
// whose Backquote is the Indian Rupee sign. Neither is invented.
import (
	"fmt"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// installLiveSpeechAndKeyboard installs window.speechSynthesis and
// navigator.keyboard on a realm.
func installLiveSpeechAndKeyboard(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	num := func(n float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(n)) }
	boolean := func(b bool) vm.LiveValue { return vm.LivePrimitive(vm.Bool(b)) }
	undef := vm.LivePrimitive(vm.Undefined())
	object := func() (vm.LiveObject, error) {
		return vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	}
	// Arrays are built the same way the DOM fixture builds them.
	array := func(values []vm.LiveValue) (vm.LiveValue, error) {
		a, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, uint32(len(values)))
		if err != nil {
			return vm.LiveValue{}, err
		}
		for i, v := range values {
			if err = a.Set(str(fmt.Sprint(i)), v); err != nil {
				return vm.LiveValue{}, err
			}
		}
		return vm.LiveValue{Object: a}, nil
	}

	// --- speechSynthesis -----------------------------------------------
	//
	// getVoices returns a FRESH array each call, as Chrome does, so a caller
	// mutating the result cannot corrupt the table.
	voices, err := r.NativeFunction("getVoices", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		record("speechSynthesis.getVoices", []vm.LiveValue{num(float64(len(liveSpeechVoices)))})
		entries := make([]vm.LiveValue, 0, len(liveSpeechVoices))
		for _, voice := range liveSpeechVoices {
			item, err := object()
			if err != nil {
				return vm.LiveValue{}, err
			}
			for _, field := range []struct {
				name  string
				value vm.LiveValue
			}{
				{"name", str(voice.Name)},
				{"lang", str(voice.Lang)},
				{"default", boolean(voice.Default)},
				{"localService", boolean(voice.LocalService)},
				{"voiceURI", str(voice.VoiceURI)},
			} {
				if err = item.Set(str(field.name), field.value); err != nil {
					return vm.LiveValue{}, err
				}
			}
			entries = append(entries, vm.LiveValue{Object: item})
		}
		return array(entries)
	})
	if err != nil {
		return err
	}
	synthesis, err := object()
	if err != nil {
		return err
	}
	if err = synthesis.Set(str("getVoices"), vm.LiveValue{Object: voices}); err != nil {
		return err
	}
	// Measured idle state on the live page.
	for _, field := range []struct {
		name  string
		value vm.LiveValue
	}{
		{"pending", boolean(false)},
		{"speaking", boolean(false)},
		{"paused", boolean(false)},
		{"onvoiceschanged", vm.LivePrimitive(vm.Null())},
	} {
		if err = synthesis.Set(str(field.name), field.value); err != nil {
			return err
		}
	}
	// cancel/pause/resume/speak exist and do nothing here: the program reads
	// the surface, and actually synthesising audio is not something a fixture
	// can honestly answer. A call is recorded so it surfaces if one happens.
	for _, name := range []string{"cancel", "pause", "resume", "speak"} {
		method := name
		fn, err := r.NativeFunction(method, 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("speechSynthesis."+method, nil)
			return undef, nil
		})
		if err != nil {
			return err
		}
		if err = synthesis.Set(str(method), vm.LiveValue{Object: fn}); err != nil {
			return err
		}
	}
	if _, err = r.Global.DefineOwnProperty(str("speechSynthesis"), vm.LiveProperty{
		Value: vm.LiveValue{Object: synthesis}, Writable: true,
		Enumerable: true, Configurable: true}); err != nil {
		return err
	}

	// navigator.keyboard is installed by its own function, because the SECOND
	// realm needs it too and must NOT get window.speechSynthesis: the clean
	// realm's global list is checked against a measured table and an
	// unexpected global name is a hard error there (live904cleanrealminstall.go).
	// A navigator MEMBER has no such constraint.
	return installLiveNavigatorKeyboard(r, record)
}

// installLiveNavigatorKeyboard installs `navigator.keyboard` on a realm.
//
// MEASURED defect this closes: the SECOND (iframe) realm never had it, because
// installLiveSpeechAndKeyboard is called for the page realm only
// (live904fixtures.go). So `nmq.navigator.keyboard` read **null**, and the
// operands show exactly what the program does with that (remaining.md §7y):
//
//	393561  nmq.navigator
//	393562  .keyboard -> null
//	393565  branch on falsy -> taken
//	393569  Promise.resolve(undefined)   <- the collector resolves UNDEFINED
//
// A same-origin iframe's navigator carries `keyboard` in Chrome exactly as the
// page's does, so null was never a measured value for it.
func installLiveNavigatorKeyboard(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(x string) vm.LiveValue { return vm.LivePrimitive(vm.String(x)) }
	num := func(f float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(f)) }
	undef := vm.LivePrimitive(vm.Undefined())
	object := func() (*vm.LiveOrdinaryObject, error) {
		return vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	}
	array := func(values []vm.LiveValue) (vm.LiveValue, error) {
		a, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, uint32(len(values)))
		if err != nil {
			return vm.LiveValue{}, err
		}
		for i, v := range values {
			if err = a.Set(str(fmt.Sprint(i)), v); err != nil {
				return vm.LiveValue{}, err
			}
		}
		return vm.LiveValue{Object: a}, nil
	}
	// --- navigator.keyboard --------------------------------------------
	//
	// getLayoutMap resolves with a real Map, built through the realm's own Map
	// constructor so it carries Map's prototype and `size`, `get`, `entries`
	// and iteration behave as the program expects. A plain object with a
	// `size` property would answer `.get` and `.size` but fail
	// `instanceof Map` and spreading.
	layout, err := r.NativeFunction("getLayoutMap", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		record("keyboard.getLayoutMap", []vm.LiveValue{num(float64(len(liveKeyboardLayout)))})
		// In a cross-origin iframe (twitch /fp) Chrome rejects (no-CDP oracle,
		// evidence/2026-10-26/oracle/xframe-kb); Kasada records
		// "Err:SecurityError" instead of the layout hash.
		if crossOrigin, _ := liveFrameCrossOrigin(r); crossOrigin {
			return liveRejectDOMException(r, "SecurityError", "getLayoutMap() must be called from a top-level browsing context or allowed by the permission policy.")
		}
		pairs := make([]vm.LiveValue, 0, len(liveKeyboardLayout))
		for _, entry := range liveKeyboardLayout {
			pair, err := array([]vm.LiveValue{str(entry[0]), str(entry[1])})
			if err != nil {
				return vm.LiveValue{}, err
			}
			pairs = append(pairs, pair)
		}
		list, err := array(pairs)
		if err != nil {
			return vm.LiveValue{}, err
		}
		constructor, err := r.Global.Get(str("Map"))
		if err != nil {
			return vm.LiveValue{}, err
		}
		buildable, ok := constructor.Object.(interface {
			Construct([]vm.LiveValue) (vm.LiveValue, error)
		})
		if !ok {
			return vm.LiveValue{}, fmt.Errorf("the realm's Map is not constructible, so " +
				"keyboard.getLayoutMap cannot return a real Map")
		}
		built, err := buildable.Construct([]vm.LiveValue{list})
		if err != nil {
			return vm.LiveValue{}, err
		}
		return r.FulfilledPromise(built)
	})
	if err != nil {
		return err
	}
	// lock/unlock complete the measured Keyboard surface. lock() returns a
	// promise in Chrome; unlock() returns undefined.
	lock, err := r.NativeFunction("lock", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		if crossOrigin, _ := liveFrameCrossOrigin(r); crossOrigin {
			return liveRejectDOMException(r, "InvalidStateError", "Failed to execute 'lock' on 'Keyboard': lock() must be called from a primary top-level browsing context.")
		}
		record("keyboard.lock", nil)
		return r.FulfilledPromise(undef)
	})
	if err != nil {
		return err
	}
	unlock, err := r.NativeFunction("unlock", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		record("keyboard.unlock", nil)
		return undef, nil
	})
	if err != nil {
		return err
	}
	// The three methods live on Keyboard.PROTOTYPE, not on the instance.
	//
	// This matters because it is read: the program calls
	// `Object.getOwnPropertyNames(navigator.keyboard)` three times (the trace
	// shows `getOwnPropertyNames ... keyboard keyboard Object`). With the
	// methods as own properties the answer was
	// ["getLayoutMap","lock","unlock"]; in Chrome the instance has NO own
	// properties at all, because WebIDL puts interface members on the
	// prototype. The same difference is recorded for BatteryManager in
	// livenavfixture.go, where it was noted and left; here it is observable
	// through a direct own-name enumeration, so it is fixed.
	//
	// The order and membership are the measured
	// Object.getOwnPropertyNames(Keyboard.prototype) in liveKeyboardProtoOwn,
	// which until now no installer read. Interface members are writable,
	// NON-enumerable and configurable, which is what WebIDL specifies and what
	// keeps them out of Object.keys while leaving them in a prototype
	// own-name list.
	keyboardPrototype, err := object()
	if err != nil {
		return err
	}
	keyboardMembers := map[string]vm.LiveValue{
		"getLayoutMap": {Object: layout},
		"lock":         {Object: lock},
		"unlock":       {Object: unlock},
	}
	for _, name := range liveKeyboardProtoOwn {
		if name == "constructor" {
			continue
		}
		member, ok := keyboardMembers[name]
		if !ok {
			return fmt.Errorf("liveKeyboardProtoOwn names %q but no implementation exists", name)
		}
		if _, err = keyboardPrototype.DefineOwnProperty(str(name),
			vm.LiveProperty{Value: member, Writable: true, Configurable: true}); err != nil {
			return err
		}
	}
	// The Keyboard constructor exists only so `constructor` is the last own
	// name on the prototype, as the measurement records.
	keyboardConstructor, err := r.NativeFunction("Keyboard", 0, true,
		func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("Keyboard", nil)
			return vm.LiveValue{}, r.Coercion.TypeError("Illegal constructor")
		})
	if err != nil {
		return err
	}
	if _, err = keyboardConstructor.DefineOwnProperty(str("prototype"),
		vm.LiveProperty{Value: vm.LiveValue{Object: keyboardPrototype}}); err != nil {
		return err
	}
	if _, err = keyboardPrototype.DefineOwnProperty(str("constructor"),
		vm.LiveProperty{Value: vm.LiveValue{Object: keyboardConstructor},
			Writable: true, Configurable: true}); err != nil {
		return err
	}
	// The instance itself: no own properties, exactly as Chrome reports.
	keyboard, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: keyboardPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	navigator, err := r.Global.Get(str("navigator"))
	if err != nil {
		return err
	}
	if navigator.Object == nil {
		return fmt.Errorf("navigator is absent, so navigator.keyboard cannot be installed")
	}
	// DefineOwnProperty, NOT Set.
	//
	// MEASURED defect: `keyboard` is declared `Kind: "accessor"` in
	// livechromeprotodata.go, and browserProtoStub returns nil for an accessor
	// kind, so `Navigator.prototype.keyboard` is an accessor stub that yields
	// null. A plain `Set` respects a prototype accessor — it calls its setter,
	// or is dropped when there is none — so this value never became an own
	// property and every read fell through to the stub and got **null**. The
	// operands show the consequence: a collector reads `navigator.keyboard`,
	// takes the falsy branch and resolves `undefined` (remaining.md §7y.2,
	// step 393,562).
	//
	// Defining the own property shadows the prototype accessor, which is what
	// a browser's own navigator does.
	owner, ok := navigator.Object.(vm.LiveOwnPropertyObject)
	if !ok {
		return fmt.Errorf("navigator is %T and cannot carry an own keyboard property", navigator.Object)
	}
	_, err = owner.DefineOwnProperty(str("keyboard"),
		vm.LiveProperty{Value: vm.LiveValue{Object: keyboard},
			Writable: true, Enumerable: true, Configurable: true})
	return err
}
