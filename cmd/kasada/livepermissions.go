package main

// Permission states, measured.
//
// The fixture answered `navigator.permissions.query()` with `state: "prompt"`
// for EVERY permission name. MEASURED in real Chrome 155 on this machine at
// the live /fp origin, three of twelve are "granted" and two THROW:
//
//	geolocation          prompt
//	notifications        prompt
//	camera               prompt
//	microphone           prompt
//	midi                 prompt
//	persistent-storage   prompt
//	clipboard-read       prompt
//	background-sync      **granted**
//	accelerometer        **granted**
//	payment-handler      **granted**
//	web-app-installation **TypeError**
//	xr-spatial-tracking  **TypeError**
//
// This matters directly: the `pd` envelope field is the permissions aggregate
// and is one of the fields still arriving as `{}` (remaining.md §2.9a). A
// uniform "prompt" is also internally odd — background-sync and
// payment-handler are granted by default in Chrome without any user action, so
// a browser reporting them as "prompt" is reporting something Chrome does not
// do.
//
// The two that throw are CORRECT browser behaviour and must keep throwing:
// they are the three remaining calls-on-an-undefined-target in our run, and
// Chrome rejects the same two names (§2.21).
import (
	"errors"
	"fmt"
	"sort"
	"strconv"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveMeasuredPermissionStates maps a permission name to the state real
// Chrome 155 reports. A name absent from this table falls back to "prompt",
// which is Chrome's answer for every name measured that does not appear here.
var liveMeasuredPermissionStates = map[string]string{
	"geolocation":        "prompt",
	"notifications":      "prompt",
	"camera":             "prompt",
	"microphone":         "prompt",
	"midi":               "prompt",
	"persistent-storage": "prompt",
	"clipboard-read":     "prompt",
	"background-sync":    "granted",
	"accelerometer":      "granted",
	"payment-handler":    "granted",
	// MEASURED separately, after the unsettled-promise analysis named these
	// two: `storage-access` is **granted** on this origin (we were answering
	// "prompt"), and `top-level-storage-access` resolves "prompt" only when a
	// `requestedOrigin` is supplied — see liveMeasuredPermissionOriginRequired.
	// 2026-10-26: inside the /fp iframe Chrome answers "prompt" (two
	// decrypted real bodies, row 367, stable); "granted" was top-level.
	"storage-access":           "prompt",
	"top-level-storage-access": "prompt",
	// MEASURED 2026-10-21 in real Chrome 155 ON THE LIVE ORIGIN
	// (https://sso.secureserver.net, isSecureContext true, webdriver false —
	// evidence/2026-10-21/chrome-perm/). This is the context this file's own
	// comment below requires, and it re-confirmed all twelve entries above.
	//
	// These five were falling back to "prompt" and FOUR of them are granted
	// while one is denied, so the fixture was answering the wrong state for
	// each — and these feed the permission collector, which is the same
	// collector whose Object.keys(...).sort(cmp) exposed the missing
	// Array.prototype.sort (§11.30).
	"clipboard-write":          "granted",
	"gyroscope":                "granted",
	"magnetometer":             "granted",
	"screen-wake-lock":         "granted",
	"periodic-background-sync": "denied",
	// Measured in the same pass and confirming the "prompt" fallback, recorded
	// so a later reader need not re-measure to know they were checked.
	"idle-detection":    "prompt",
	"local-fonts":       "prompt",
	"window-management": "prompt",
	// 2026-10-25/26: two decrypted real Chrome /tl bodies (stable across
	// sessions) report keyboard-lock and pointer-lock granted (row 367).
	"keyboard-lock": "granted",
	"pointer-lock":  "granted",
}

// liveMeasuredPermissionNotSupported: names Chrome rejects with a
// NotSupportedError DOMException rather than a TypeError — push without
// userVisibleOnly:true (row 367 puts psh under "N").
var liveMeasuredPermissionNotSupported = map[string]string{
	"push": "Push Permission without userVisibleOnly:true isn't supported yet.",
}

// liveMeasuredPermissionOriginRequired are names Chrome REFUSES unless the
// descriptor carries a `requestedOrigin`.
//
// MEASURED: `permissions.query({name:"top-level-storage-access"})` with no
// requestedOrigin throws `TypeError: Failed to execute 'query' on
// 'Permissions': The requested origin is invalid.`, while the same name WITH a
// requestedOrigin resolves "prompt". The live program supplies
// `requestedOrigin: location.origin`, so it takes the resolving path — but a
// fixture that resolves either way answers a call Chrome would reject.
var liveMeasuredPermissionOriginRequired = map[string]string{
	"top-level-storage-access": "Failed to execute 'query' on 'Permissions': " +
		"The requested origin is invalid.",
}

// liveMeasuredPermissionRejections are the names Chrome's own
// permissions.query REJECTS with a TypeError. Answering these with a state
// would be inventing a capability Chrome refuses to report.
// MEASURED, real Google Chrome 155.0.8059.85, navigator.webdriver false
// (evidence/2026-10-20/perm): of the forty names the program sweeps, Chrome
// REJECTS **fourteen**, not the two this table used to carry. The fixture
// resolved the other twelve as "prompt", which sent the program down the
// `.then` branch of its `query(name).then(push).catch(next)` chain where a
// browser takes `.catch` — a different code path for a third of the sweep.
//
// These rejections are about NAME VALIDITY and FEATURE FLAGS, not permission
// state, so unlike the states they are not context-dependent and are safe to
// take from this measurement. (The states in that same capture were read in a
// NON-SECURE context — `isSecureContext: false` on about:blank — where Chrome
// answers "denied" for almost everything, so they are NOT copied here; the
// states in liveMeasuredPermissionStates stay as measured on the live /fp
// origin. Copying them would repeat the §2.7 wrong-context mistake.)
//
// One existing entry was also WRONG: Chrome says "The Web App **Install** API",
// not "The Web App **Installation** API".
var liveMeasuredPermissionRejections = map[string]string{
	// Names that are not valid PermissionName enum values at all.
	"accessibility-events": livePermissionEnumRejection("accessibility-events"),
	"ar":                   livePermissionEnumRejection("ar"),
	"bluetooth":            livePermissionEnumRejection("bluetooth"),
	"compute-pressure":     livePermissionEnumRejection("compute-pressure"),
	"hand-tracking":        livePermissionEnumRejection("hand-tracking"),
	"xr-spatial-tracking":  livePermissionEnumRejection("xr-spatial-tracking"),
	// Valid names whose feature is not enabled in this build.
	"ambient-light-sensor": "Failed to execute 'query' on 'Permissions': " +
		"GenericSensorExtraClasses flag is not enabled.",
	"fullscreen": "Failed to execute 'query' on 'Permissions': " +
		"Fullscreen Permission only supports allowWithoutGesture:true.",
	"geolocation-approximate": "Failed to execute 'query' on 'Permissions': " +
		"Permission API support for approximate geolocation is not enabled.",
	"nfc": "Failed to execute 'query' on 'Permissions': Web NFC is not enabled.",
	"speaker-selection": "Failed to execute 'query' on 'Permissions': " +
		"The Speaker Selection API is not enabled.",
	"system-wake-lock": "Failed to execute 'query' on 'Permissions': " +
		"System Wake Lock is not enabled.",
	"web-app-installation": "Failed to execute 'query' on 'Permissions': " +
		"The Web App Install API is not enabled.",
	// Row 367 (decrypted real bodies, stable) puts these under "T" too.
	"smart-card":       livePermissionEnumRejection("smart-card"),
	"vr":               livePermissionEnumRejection("vr"),
	"window-placement": livePermissionEnumRejection("window-placement"),
	"web-printing":     livePermissionEnumRejection("web-printing"),
	"web-share":        livePermissionEnumRejection("web-share"),
}

// livePermissionEnumRejection is Chrome's wording for a name that is not a
// member of the PermissionName enum, measured verbatim.
func livePermissionEnumRejection(name string) string {
	return "Failed to execute 'query' on 'Permissions': " +
		"Failed to read the 'name' property from 'PermissionDescriptor': " +
		"The provided value '" + name + "' is not a valid enum value of type PermissionName."
}

// livePermissionState reports the measured state for a name.
func livePermissionState(name string) string {
	if state, ok := liveMeasuredPermissionStates[name]; ok {
		return state
	}
	return "prompt"
}

// livePermissionNames lists the measured names, sorted, for the JS twin so
// both hosts answer from one table.
func livePermissionNames() []string {
	names := make([]string, 0, len(liveMeasuredPermissionStates))
	for name := range liveMeasuredPermissionStates {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// livePermissionStatesJS renders the table as a JS object literal.
func livePermissionStatesJS() string {
	out := "{"
	for i, name := range livePermissionNames() {
		if i > 0 {
			out += ","
		}
		out += strconv.Quote(name) + ":" + strconv.Quote(liveMeasuredPermissionStates[name])
	}
	return out + "}"
}

// livePermissionRejectionsJS renders the rejection table as a JS object
// literal, so the Node twin refuses the same two names with the same wording.
func livePermissionRejectionsJS() string {
	names := make([]string, 0, len(liveMeasuredPermissionRejections))
	for name := range liveMeasuredPermissionRejections {
		names = append(names, name)
	}
	sort.Strings(names)
	out := "{"
	for i, name := range names {
		if i > 0 {
			out += ","
		}
		out += strconv.Quote(name) + ":" + strconv.Quote(liveMeasuredPermissionRejections[name])
	}
	return out + "}"
}

// liveRejectDOMException returns a promise rejected with a DOMException-like
// error: name and message set, prototype DOMException.prototype when the
// realm has one, code 9 for NotSupportedError as in WebIDL.
func liveRejectDOMException(r *vm.LiveCoreRealm, name, message string) (vm.LiveValue, error) {
	err := liveDOMExceptionError(r, name, message)
	var thrown *vm.LiveThrown
	if !errors.As(err, &thrown) {
		return vm.LiveValue{}, err
	}
	return r.RejectedPromise(thrown.Value)
}

// liveDOMExceptionError is a thrown DOMException (name, message, WebIDL code)
// whose prototype is DOMException.prototype when the realm has one.
func liveDOMExceptionError(r *vm.LiveCoreRealm, name, message string) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	var thrown *vm.LiveThrown
	if !errors.As(r.Coercion.TypeError(message), &thrown) || thrown.Value.Object == nil {
		return fmt.Errorf("intrinsic error unavailable")
	}
	e := thrown.Value.Object
	if ctor, err := r.Global.Get(str("DOMException")); err == nil && ctor.Object != nil {
		if proto, err := ctor.Object.Get(str("prototype")); err == nil && proto.Object != nil {
			// Chrome: Object.getPrototypeOf(DOMException.prototype) ===
			// Error.prototype, so String(e) is "NotSupportedError: …".
			if p, ok := proto.Object.(*vm.LiveOrdinaryObject); ok {
				if parent, _ := p.GetPrototypeOf(); parent.Object == vm.LiveObject(r.ObjectPrototype) {
					if errorCtor, err := r.Global.Get(str("Error")); err == nil && errorCtor.Object != nil {
						if errorProto, err := errorCtor.Object.Get(str("prototype")); err == nil && errorProto.Object != nil {
							_, _ = p.SetPrototypeOf(errorProto)
						}
					}
				}
			}
			if o, ok := e.(interface {
				SetPrototypeOf(vm.LiveValue) (bool, error)
			}); ok {
				_, _ = o.SetPrototypeOf(proto)
			}
		}
	}
	codes := map[string]float64{"NotSupportedError": 9, "NotAllowedError": 0, "InvalidStateError": 11, "SecurityError": 18}
	for _, kv := range []struct {
		k string
		v vm.LiveValue
	}{{"name", str(name)}, {"message", str(message)}, {"code", vm.LivePrimitive(vm.Number(codes[name]))}} {
		if err := e.Set(str(kv.k), kv.v); err != nil {
			return err
		}
	}
	return thrown
}
