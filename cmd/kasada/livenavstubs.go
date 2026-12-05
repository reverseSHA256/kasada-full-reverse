package main

import (
	"fmt"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// navigator and screen members that were DECLARED stubs.
//
// run904-go.json's declared_proto_stubs listed 52 navigator members and 2
// screen members the fixture names but does not answer, and the /tl row diff
// shows 24 [null] and 12 [""] rows where the browser emits a value. MEASURED
// in real headed Google Chrome 155.0.8059.85, navigator.webdriver false, on
// https://sso.secureserver.net (evidence/2026-10-21/chrome-fp429/navstubs.json):
// 24 of the navigator members are host OBJECTS with their own class, 26 are
// functions, and two are plain values.
//
// Only what was measured is installed. The 22 functions that return a promise
// or need arguments are left as they are: answering them would mean inventing
// a result, and the row diff does not show them as a difference.
//
// navigator.getGamepads() is the one with a surprise: Chrome returns an
// EIGHT-element array whose entries are null, not an empty array. The row diff
// independently shows a gamepad row we get wrong.

// liveNavigatorHostObjects maps a navigator member to the class
// Object.prototype.toString reports for it.
var liveNavigatorHostObjects = map[string]string{
	"clipboard":               "Clipboard",
	"credentials":             "CredentialsContainer",
	"devicePosture":           "DevicePosture",
	"geolocation":             "Geolocation",
	"hid":                     "HID",
	"ink":                     "Ink",
	"keyboard":                "Keyboard",
	"locks":                   "LockManager",
	"login":                   "NavigatorLogin",
	"managed":                 "NavigatorManagedData",
	"mediaCapabilities":       "MediaCapabilities",
	"mediaSession":            "MediaSession",
	"presentation":            "Presentation",
	"protectedAudience":       "ProtectedAudience",
	"scheduling":              "Scheduling",
	"serial":                  "Serial",
	"storageBuckets":          "StorageBucketManager",
	"userActivation":          "UserActivation",
	"virtualKeyboard":         "VirtualKeyboard",
	"wakeLock":                "WakeLock",
	"webkitPersistentStorage": "DeprecatedStorageQuota",
	"webkitTemporaryStorage":  "DeprecatedStorageQuota",
	"windowControlsOverlay":   "WindowControlsOverlay",
	"xr":                      "XRSystem",
}

// liveNavigatorValues are the measured plain values.
var liveNavigatorValues = map[string]vm.LiveValue{
	"cpuPerformance": vm.LivePrimitive(vm.Number(4.0)),
	"deprecatedRunAdAuctionEnforcesKAnonymity": vm.LivePrimitive(vm.Bool(false)),
}

// liveNavigatorBoolFunctions are the zero-argument predicates and what they
// return on this machine.
var liveNavigatorBoolFunctions = map[string]bool{
	"canLoadAdAuctionFencedFrame": false,
	"canShare":                    false,
	"javaEnabled":                 false,
}

// liveScreenValues are the measured screen members. screen.onchange is null,
// like every other event handler.
var liveScreenValues = map[string]vm.LiveValue{
	"isExtended": vm.LivePrimitive(vm.Bool(false)),
	"onchange":   vm.LivePrimitive(vm.Null()),
}

// liveGamepadsLength is how many slots navigator.getGamepads() returns.
const liveGamepadsLength = 8

// installLiveNavigatorStubs answers the measured navigator and screen members.
// Each is skipped when it already has a non-undefined value, so a working
// implementation is never shadowed.
func installLiveNavigatorStubs(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) (map[string]int, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	counts := map[string]int{}
	type target struct {
		Name   string
		Owner  vm.LiveObject
		Values map[string]vm.LiveValue
	}
	navValue, err := r.Global.Get(str("navigator"))
	if err != nil {
		return counts, err
	}
	screenValue, err := r.Global.Get(str("screen"))
	if err != nil {
		return counts, err
	}
	define := func(owner vm.LiveObject, name string, value vm.LiveValue, enumerable bool) (bool, error) {
		if owner == nil {
			return false, nil
		}
		existing, err := owner.Get(str(name))
		if err != nil {
			return false, err
		}
		if existing.Object != nil || existing.Symbol != nil ||
			existing.Primitive.Kind != vm.KindUndefined {
			return false, nil
		}
		definer, ok := owner.(interface {
			DefineOwnProperty(vm.LiveValue, vm.LiveProperty) (bool, error)
		})
		if !ok {
			return false, nil
		}
		_, err = definer.DefineOwnProperty(str(name), vm.LiveProperty{
			Value: value, Writable: true, Enumerable: enumerable, Configurable: true})
		return err == nil, err
	}
	for _, t := range []target{
		{"navigator", navValue.Object, liveNavigatorValues},
		{"screen", screenValue.Object, liveScreenValues},
	} {
		for name, value := range t.Values {
			ok, err := define(t.Owner, name, value, true)
			if err != nil {
				return counts, err
			}
			if ok {
				counts[t.Name+".values"]++
			}
		}
	}
	// The 24 host objects. A tagged ordinary object is enough for the reads the
	// program makes — a member access returns undefined instead of throwing,
	// and Object.prototype.toString reports the right class. It does not claim
	// to implement any of these interfaces.
	for name, tag := range liveNavigatorHostObjects {
		object, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return counts, err
		}
		if _, err = object.DefineOwnProperty(vm.LiveToStringTagKey(),
			vm.LiveProperty{Value: str(tag), Configurable: true}); err != nil {
			return counts, err
		}
		ok, err := define(navValue.Object, name, vm.LiveValue{Object: object}, true)
		if err != nil {
			return counts, err
		}
		if ok {
			counts["navigator.objects"]++
		}
	}
	// The zero-argument predicates.
	for name, result := range liveNavigatorBoolFunctions {
		answer := result
		label := name
		function, err := r.NativeFunction(name, 0, false,
			func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record("navigator."+label, nil)
				return vm.LivePrimitive(vm.Bool(answer)), nil
			})
		if err != nil {
			return counts, err
		}
		ok, err := define(navValue.Object, name, vm.LiveValue{Object: function}, true)
		if err != nil {
			return counts, err
		}
		if ok {
			counts["navigator.predicates"]++
		}
	}
	// getGamepads: EIGHT null slots, measured, not an empty array.
	gamepads, err := r.NativeFunction("getGamepads", 0, false,
		func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("navigator.getGamepads", nil)
			list, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
			if err != nil {
				return vm.LiveValue{}, err
			}
			for index := 0; index < liveGamepadsLength; index++ {
				if err = list.Set(str(fmt.Sprint(index)), vm.LivePrimitive(vm.Null())); err != nil {
					return vm.LiveValue{}, err
				}
			}
			return vm.LiveValue{Object: list}, nil
		})
	if err != nil {
		return counts, err
	}
	ok, err := define(navValue.Object, "getGamepads", vm.LiveValue{Object: gamepads}, true)
	if err != nil {
		return counts, err
	}
	if ok {
		counts["navigator.getGamepads"]++
	}
	return counts, nil
}
