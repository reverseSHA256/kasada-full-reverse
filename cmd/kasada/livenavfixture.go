package main

import (
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// Declared navigator extension for the fingerprint profile. The keys are the
// ones the ORIGINAL program reads, enumerated by running the generated oracle
// with a logging Proxy around navigator (getBattery, gpu, userAgentData,
// userAgent, bluetooth, usb, hardwareConcurrency, mediaDevices, storage,
// platform, language, webdriver, plugins, vendor, maxTouchPoints, permissions)
// plus mimeTypes, read on the Go path. One ordered table renders the Node JS
// and builds the Go objects, so key order and values are identical. Values are
// synthetic, Chrome-shaped constants, not a captured device.

type domKV struct {
	K string
	V any
}

// domToStringTagKey is a reserved key in a domObj: its value is the class name
// Object.prototype.toString should report, installed as Symbol.toStringTag
// rather than as a member. It exists because the measured navigator host
// objects each have their own class ([object Clipboard], [object XRSystem] and
// so on) and an untagged ordinary object reports [object Object], which is a
// visible difference from a browser.
const domToStringTagKey = "@@toStringTag"

// domObj is an ordered object literal.
type domObj []domKV

// domFn is a declared method. Kind selects the behavior shared by both sides:
// "resolve" returns an already-fulfilled promise of Value; "item" and
// "namedItem" index an array-like receiver; "query" is permissions.query.
type domFn struct {
	Name  string
	Len   int
	Kind  string
	Value any
	Field string // namedItem: the property compared with the argument
}

// domPlugin is one entry of navigator.plugins.
//
// A Plugin in Chrome is ARRAY-LIKE over its MimeTypes: it carries `length`,
// indexed entries and `item`/`namedItem`, exactly as PluginArray does over its
// Plugins. This used to declare `length: 2` with NO indexed entries, so
// `plugin[0]` and `plugin[1]` were undefined while length claimed two, and the
// program's
//
//	Array.from(kgb.navigator.plugins).map(...)  ->  Array.from(plugin).map(m => m.type)
//
// chain read `.type` of undefined — 10 throws in one run, traced through the
// throws report's own path (`... navigator plugins map  name PDF Viewer ...
// description Portable Document Format ... Array from map`).
//
// The two MIME types are the measured ones, already in the tree as
// chromePlugins[i].MimeTypes: application/pdf and text/pdf, both with suffixes
// "pdf" and the same description. That table had never been consumed by any
// installer, which is why the gap survived.
//
// `enabledPlugin` is deliberately omitted. Chrome's MimeType carries a
// reference back to its Plugin, which is a cycle; this fixture's declarative
// object graph has no way to express one, and the top-level navigator.mimeTypes
// entries below omit it for the same reason. Recorded rather than silently
// approximated.
var domPlugin = func(name string) domObj {
	mime := func(kind string) domObj {
		return domObj{{"type", kind}, {"suffixes", "pdf"},
			{"description", "Portable Document Format"}}
	}
	return domObj{
		{"name", name},
		{"filename", "internal-pdf-viewer"},
		{"description", "Portable Document Format"},
		{"length", 2.0},
		{"0", mime("application/pdf")},
		{"1", mime("text/pdf")},
		{"item", domFn{Name: "item", Len: 1, Kind: "item"}},
		{"namedItem", domFn{Name: "namedItem", Len: 1, Kind: "namedItem", Field: "type"}},
	}
}

var domNavigatorExtra = domObj{
	// MEASURED 2026-10-21 in real headed Chrome 155.0.8059.85, webdriver
	// false, on https://sso.secureserver.net
	// (evidence/2026-10-21/chrome-fp429/navstubs.json). These were all listed
	// by run904-go.json as DECLARED STUBS: named by the captured member table
	// and answered by nothing, which is why 47 of our rows were [null] and 49
	// were [""] against the browser's 24 and 35.
	//
	// The 22 navigator functions that return a promise or need arguments are
	// deliberately NOT here: answering them means inventing a result, and the
	// row diff does not show them as a difference.
	{"canLoadAdAuctionFencedFrame", domFn{Name: "canLoadAdAuctionFencedFrame", Len: 0, Kind: "value", Value: false}},
	{"canShare", domFn{Name: "canShare", Len: 0, Kind: "value", Value: false}},
	{"clipboard", domObj{{domToStringTagKey, "Clipboard"}}},
	{"cpuPerformance", 4.0},
	{"credentials", domObj{{domToStringTagKey, "CredentialsContainer"}}},
	{"deprecatedRunAdAuctionEnforcesKAnonymity", false},
	{"devicePosture", domObj{{domToStringTagKey, "DevicePosture"}}},
	{"geolocation", domObj{{domToStringTagKey, "Geolocation"}}},
	// MEASURED: EIGHT null slots, not an empty array.
	{"getGamepads", domFn{Name: "getGamepads", Len: 0, Kind: "value", Value: []any{nil, nil, nil, nil, nil, nil, nil, nil}}},
	{"hid", domObj{{domToStringTagKey, "HID"}}},
	{"ink", domObj{{domToStringTagKey, "Ink"}}},
	{"javaEnabled", domFn{Name: "javaEnabled", Len: 0, Kind: "value", Value: false}},
	{"keyboard", domObj{{domToStringTagKey, "Keyboard"}}},
	{"locks", domObj{{domToStringTagKey, "LockManager"}}},
	{"login", domObj{{domToStringTagKey, "NavigatorLogin"}}},
	{"managed", domObj{{domToStringTagKey, "NavigatorManagedData"}}},
	{"mediaCapabilities", domObj{{domToStringTagKey, "MediaCapabilities"}}},
	{"mediaSession", domObj{{domToStringTagKey, "MediaSession"}}},
	{"presentation", domObj{{domToStringTagKey, "Presentation"}}},
	{"protectedAudience", domObj{{domToStringTagKey, "ProtectedAudience"}}},
	{"scheduling", domObj{{domToStringTagKey, "Scheduling"}}},
	{"serial", domObj{{domToStringTagKey, "Serial"}}},
	{"storageBuckets", domObj{{domToStringTagKey, "StorageBucketManager"}}},
	{"userActivation", domObj{{domToStringTagKey, "UserActivation"}}},
	{"virtualKeyboard", domObj{{domToStringTagKey, "VirtualKeyboard"}}},
	{"wakeLock", domObj{{domToStringTagKey, "WakeLock"}}},
	{"webkitPersistentStorage", domObj{{domToStringTagKey, "DeprecatedStorageQuota"}}},
	{"webkitTemporaryStorage", domObj{{domToStringTagKey, "DeprecatedStorageQuota"}}},
	{"windowControlsOverlay", domObj{{domToStringTagKey, "WindowControlsOverlay"}}},
	{"xr", domObj{{domToStringTagKey, "XRSystem"}}},
	// One declaration, measured; see liveuseragent.go.
	{"languages", liveChromeLanguages()},
	// MEASURED 16 on this machine in real Chrome 155. It was 8, which went with
	// the old "Apple M1" GPU string and 8 cores; this machine reports 15 cores
	// and 16 GB, and every other measured value in the fixture comes from here.
	{"deviceMemory", 16.0},
	{"maxTouchPoints", 0.0},
	{"vendor", "Google Inc."},
	{"vendorSub", ""},
	{"product", "Gecko"},
	{"productSub", "20030107"},
	{"appName", "Netscape"},
	{"appCodeName", "Mozilla"},
	{"appVersion", liveChromeAppVersion},
	{"webdriver", false},
	{"pdfViewerEnabled", true},
	{"doNotTrack", nil},
	{"onLine", true},
	{"cookieEnabled", true},
	{"connection", domObj{{"effectiveType", "4g"}, {"rtt", 100.0}, {"downlink", 10.0}, {"saveData", false}}}, // rtt 100: decrypted real body rows 130/453
	{"plugins", domObj{
		{"0", domPlugin("PDF Viewer")}, {"1", domPlugin("Chrome PDF Viewer")}, {"2", domPlugin("Chromium PDF Viewer")},
		{"3", domPlugin("Microsoft Edge PDF Viewer")}, {"4", domPlugin("WebKit built-in PDF")},
		{"length", 5.0},
		{"item", domFn{Name: "item", Len: 1, Kind: "item"}},
		{"namedItem", domFn{Name: "namedItem", Len: 1, Kind: "namedItem", Field: "name"}},
		{"refresh", domFn{Name: "refresh", Len: 0, Kind: "const"}},
	}},
	{"mimeTypes", domObj{
		{"0", domObj{{"type", "application/pdf"}, {"suffixes", "pdf"}, {"description", "Portable Document Format"}}},
		{"1", domObj{{"type", "text/pdf"}, {"suffixes", "pdf"}, {"description", "Portable Document Format"}}},
		{"length", 2.0},
		{"item", domFn{Name: "item", Len: 1, Kind: "item"}},
		{"namedItem", domFn{Name: "namedItem", Len: 1, Kind: "namedItem", Field: "type"}},
	}},
	{"permissions", domObj{{"query", domFn{Name: "query", Len: 1, Kind: "query"}}}},
	// BatteryManager, measured in Chrome 152: charging true, chargingTime 0,
	// level 1, dischargingTime **Infinity**.
	//
	// A WRONG "correction" was made here and reverted. Reading the value back
	// through evaluate_script reported null, so dischargingTime was changed to
	// null — and that broke the oracle with null.toString(). The cause was the
	// MCP's JSON transport: JSON.stringify({x: Infinity}) is {"x":null}, so a
	// numeric read cannot tell Infinity, NaN and -0 apart from null. Re-measured
	// as String(b.dischargingTime) -> "Infinity", b.dischargingTime === Infinity
	// -> true. Any future measurement of a value that could be non-finite must
	// cross the transport as a STRING.
	//
	// Recorded difference, not fixed: Chrome keeps all four on
	// BatteryManager.prototype with ZERO own properties on the instance, so
	// Object.keys(battery) and JSON.stringify(battery) are {} there; this
	// fixture carries them as own properties. The field reads the same either
	// way and the program's own output for it is {}, so it is evidently
	// enumerating own properties and getting the right answer.
	{"getBattery", domFn{Name: "getBattery", Len: 0, Kind: "resolve", Value: domObj{{"charging", true}, {"chargingTime", 0.0}, {"dischargingTime", math.Inf(1)}, {"level", 1.0}}}},
	{"userAgentData", domObj{
		{"brands", uaBrandsDom(liveChromeMajorVersion, "Google Chrome")}, // same order as sec-ch-ua
		{"mobile", false},
		{"platform", "macOS"},
		{"getHighEntropyValues", domFn{Name: "getHighEntropyValues", Len: 1, Kind: "resolve", Value: domObj{{"architecture", "arm"}, {"bitness", "64"}, {"mobile", false}, {"model", ""}, {"platform", "macOS"}, {"platformVersion", "27.0.1"}, {"uaFullVersion", "159.0.8154.59"}, {"wow64", false}}}},
	}},
	// getPreferredCanvasFormat was ABSENT, and its absence broke a collector.
	// The chain at the VM's call-on-undefined site (step 35,385) ends
	// `getParameter UNMASKED_RENDERER_WEBGL getParameter MAX_TEXTURE_SIZE gpu
	// getPreferredCanvasFormat`, so the WebGL collector calls it; the call threw,
	// the VM caught it, and that collector's wrapper promise stayed pending.
	// MEASURED in Chrome on the live /fp page: it returns "bgra8unorm" (and
	// `typeof navigator.gpu` is "object").
	{"gpu", domObj{
		{"requestAdapter", domFn{Name: "requestAdapter", Len: 0, Kind: "resolve", Value: nil}},
		{"getPreferredCanvasFormat", domFn{Name: "getPreferredCanvasFormat", Len: 0,
			Kind: "value", Value: "bgra8unorm"}},
	}},
	{"bluetooth", domObj{{"getAvailability", domFn{Name: "getAvailability", Len: 0, Kind: "resolve", Value: false}}}},
	{"usb", domObj{{"getDevices", domFn{Name: "getDevices", Len: 0, Kind: "resolve", Value: []any{}}}}},
	// enumerateDevices resolved an EMPTY array, which is not what a Mac with a
	// built-in microphone, camera and speakers reports. Chrome discloses one
	// entry PER DEVICE KIND before permission is granted, with deviceId, label
	// and groupId all empty strings — the device exists, its identity does not
	// leak. An empty list is a machine with no audio or video hardware at all.
	// This collector is one of the five that arm an 800 ms race (timer id 16)
	// and whose real member never settles, leaving the run idle from virtual
	// time 500 ms to 800 ms (remaining.md §5b/§5c).
	{"mediaDevices", domObj{{"enumerateDevices", domFn{Name: "enumerateDevices", Len: 0, Kind: "resolve",
		Value: []any{
			domObj{{"deviceId", ""}, {"kind", "audioinput"}, {"label", ""}, {"groupId", ""}},
			domObj{{"deviceId", ""}, {"kind", "videoinput"}, {"label", ""}, {"groupId", ""}},
			domObj{{"deviceId", ""}, {"kind", "audiooutput"}, {"label", ""}, {"groupId", ""}},
		}}}}},
	// StorageManager. estimate() and persisted() are both measured in Chrome
	// 152: estimate resolves {quota,usage,usageDetails} and persisted resolves
	// false for an unpersisted origin. persisted() was missing, so the program
	// read a property off undefined and the field threw.
	{"storage", domObj{
		// usageDetails was MEASURED (the note above records estimate resolving
		// {quota,usage,usageDetails}) but never implemented, so the collector
		// that reads it got undefined. `navigator.storage.estimate` is the
		// wrapper CLAUDE.md §7 names as "the API the fixture already resolves
		// yet whose wrapper still never settles", and it is one of the five
		// collectors that arm an 800 ms race (timer id 19) while the run sits
		// idle from virtual time 500 ms to 800 ms (remaining.md §5b). An empty
		// object is the shape Chrome reports for an origin whose usage is 0,
		// which is what this fixture declares.
		{"estimate", domFn{Name: "estimate", Len: 0, Kind: "resolve", Value: domObj{{"quota", 10737418240.0}, {"usage", 0.0}, {"usageDetails", domObj{}}}}},
		{"persisted", domFn{Name: "persisted", Len: 0, Kind: "resolve", Value: false}},
	}},
	// ServiceWorkerContainer. The program reads
	// navigator.serviceWorker.getRegistration(); a page with no worker
	// registered resolves it with undefined, which is the declared answer here.
	// Chrome keeps serviceWorker as an enumerable accessor on
	// Navigator.prototype and only in a secure context.
	{"serviceWorker", domObj{
		{"controller", nil},
		{"oncontrollerchange", nil},
		{"onmessage", nil},
		{"onmessageerror", nil},
		{"getRegistration", domFn{Name: "getRegistration", Len: 0, Kind: "resolve", Value: nil}},
		{"getRegistrations", domFn{Name: "getRegistrations", Len: 0, Kind: "resolve", Value: []any{}}},
		{"register", domFn{Name: "register", Len: 1, Kind: "resolve", Value: nil}},
		{"startMessages", domFn{Name: "startMessages", Len: 0, Kind: "const"}},
	}},
}

const domPermissionsMissingArgument = "Failed to execute 'query' on 'Permissions': 1 argument required, but only 0 present."

func domJSNumber(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case math.IsNaN(f):
		return "NaN"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// domRenderJS renders a table value as a JS expression. path names the
// recorded host event for methods.
func domRenderJS(v any, path string) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return strconv.Quote(x)
	case float64:
		return domJSNumber(x)
	case bool:
		return strconv.FormatBool(x)
	case []any:
		parts := make([]string, len(x))
		for i, item := range x {
			parts[i] = domRenderJS(item, path)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case domObj:
		parts := []string{}
		for _, kv := range x {
			if kv.K == domToStringTagKey {
				// Rendered as a computed Symbol.toStringTag property so the
				// Node twin reports the same class as the Go realm.
				parts = append(parts, "[Symbol.toStringTag]:"+strconv.Quote(kv.V.(string)))
				continue
			}
			parts = append(parts, strconv.Quote(kv.K)+":"+domRenderJS(kv.V, path+"."+kv.K))
		}
		return "{" + strings.Join(parts, ",") + "}"
	case domFn:
		params := []string{"a", "b", "c"}[:x.Len]
		head := "function " + x.Name + "(" + strings.Join(params, ",") + "){rec(" + strconv.Quote(path) + ",[wire(arguments.length)]);"
		switch x.Kind {
		case "resolve":
			return head + "return Promise.resolve(" + domRenderJS(x.Value, path) + ")}"
		case "pending":
			// Never settles: a host answer slower than every race around it.
			return head + "return new Promise(function(){})}"
		case "value":
			// A synchronous factory: returns a fresh declared object each call,
			// the way createOscillator and friends return a new node.
			return head + "return " + domRenderJS(x.Value, path) + "}"
		case "const":
			return head + "return undefined}"
		case "item":
			return head + "var v=this[Number(a)>>>0];return v===undefined?null:v}"
		case "namedItem":
			return head + "var s=String(a);for(var i=0;i<this.length;i++)if(this[i]&&this[i]." + x.Field + "===s)return this[i];return null}"
		case "query":
			// Both hosts answer from the one measured table in
			// livepermissions.go: the measured state per name, and a TypeError
			// for the two names Chrome itself refuses.
			return head +
				"if(arguments.length===0)return Promise.reject(new TypeError(" +
				strconv.Quote(domPermissionsMissingArgument) + "));" +
				"var PS=" + livePermissionStatesJS() + ",PR=" + livePermissionRejectionsJS() + ";" +
				"var nm=a&&a.name;" +
				"if(Object.prototype.hasOwnProperty.call(PR,nm))return Promise.reject(new TypeError(PR[nm]));" +
				"return Promise.resolve({state:(Object.prototype.hasOwnProperty.call(PS,nm)?PS[nm]:\"prompt\")," +
				"name:nm,onchange:null})}"
		}
	}
	panic(fmt.Sprintf("unsupported navigator fixture value %T", v))
}

// installBootstrapNavigatorExtra is the Go side of the same table.
// domValueBuilder returns the shared builder that turns one declared table
// entry into a realm value. The Node side renders the same entries with
// domRenderJS, so both hosts are driven by one table.
func domValueBuilder(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) func(any, string) (vm.LiveValue, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	num := func(n float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(n)) }
	undef := vm.LivePrimitive(vm.Undefined())
	null := vm.LivePrimitive(vm.Null())
	var build func(v any, path string) (vm.LiveValue, error)
	build = func(v any, path string) (vm.LiveValue, error) {
		switch x := v.(type) {
		case nil:
			return null, nil
		case string:
			return str(x), nil
		case float64:
			return num(x), nil
		case bool:
			return vm.LivePrimitive(vm.Bool(x)), nil
		case []any:
			a, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, uint32(len(x)))
			if err != nil {
				return vm.LiveValue{}, err
			}
			for i, item := range x {
				value, err := build(item, path)
				if err != nil {
					return vm.LiveValue{}, err
				}
				if err = a.Set(str(strconv.Itoa(i)), value); err != nil {
					return vm.LiveValue{}, err
				}
			}
			return vm.LiveValue{Object: a}, nil
		case domObj:
			o, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			if err != nil {
				return vm.LiveValue{}, err
			}
			for _, kv := range x {
				// domToStringTagKey is a declared class name, not a member.
				if kv.K == domToStringTagKey {
					name, ok := kv.V.(string)
					if !ok {
						return vm.LiveValue{}, fmt.Errorf("%s must be a string", domToStringTagKey)
					}
					if _, err = o.DefineOwnProperty(vm.LiveToStringTagKey(),
						vm.LiveProperty{Value: str(name), Configurable: true}); err != nil {
						return vm.LiveValue{}, err
					}
					continue
				}
				value, err := build(kv.V, path+"."+kv.K)
				if err != nil {
					return vm.LiveValue{}, err
				}
				if err = o.Set(str(kv.K), value); err != nil {
					return vm.LiveValue{}, err
				}
			}
			return vm.LiveValue{Object: o}, nil
		case domFn:
			f, err := r.NativeFunction(x.Name, float64(x.Len), false, func(this vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
				record(path, []vm.LiveValue{num(float64(len(args)))})
				arg := undef
				if len(args) > 0 {
					arg = args[0]
				}
				switch x.Kind {
				case "resolve":
					value, err := build(x.Value, path)
					if err != nil {
						return vm.LiveValue{}, err
					}
					return r.FulfilledPromise(value)
				case "pending":
					return r.NewPendingPromise()
				case "value":
					// A synchronous factory: a fresh declared object each call.
					return build(x.Value, path)
				case "const":
					return undef, nil
				case "item":
					n, err := r.Coercion.ToNumber(arg)
					if err != nil {
						return vm.LiveValue{}, err
					}
					index := uint32(0)
					if !math.IsNaN(n) && !math.IsInf(n, 0) {
						m := math.Mod(math.Trunc(n), 4294967296)
						if m < 0 {
							m += 4294967296
						}
						index = uint32(m)
					}
					if this.Object == nil {
						return vm.LiveValue{}, fmt.Errorf("item receiver is not an object")
					}
					v, err := this.Object.Get(str(strconv.FormatUint(uint64(index), 10)))
					if err != nil {
						return vm.LiveValue{}, err
					}
					if v.Object == nil && v.Symbol == nil && v.Primitive.Kind == vm.KindUndefined {
						return null, nil
					}
					return v, nil
				case "namedItem":
					s, err := r.Coercion.ToString(arg)
					if err != nil {
						return vm.LiveValue{}, err
					}
					if this.Object == nil {
						return vm.LiveValue{}, fmt.Errorf("namedItem receiver is not an object")
					}
					length, err := this.Object.Get(str("length"))
					if err != nil {
						return vm.LiveValue{}, err
					}
					n, err := r.Coercion.ToNumber(length)
					if err != nil {
						return vm.LiveValue{}, err
					}
					for i := 0; float64(i) < n; i++ {
						item, err := this.Object.Get(str(strconv.Itoa(i)))
						if err != nil {
							return vm.LiveValue{}, err
						}
						if item.Object == nil {
							continue
						}
						field, err := item.Object.Get(str(x.Field))
						if err != nil {
							return vm.LiveValue{}, err
						}
						if field.Object == nil && field.Symbol == nil && field.Primitive.Kind == vm.KindString && field.Primitive.Str == s {
							return item, nil
						}
					}
					return null, nil
				case "query":
					if len(args) == 0 {
						var thrown *vm.LiveThrown
						if !errors.As(r.Coercion.TypeError(domPermissionsMissingArgument), &thrown) {
							return vm.LiveValue{}, fmt.Errorf("intrinsic TypeError unavailable")
						}
						return r.RejectedPromise(thrown.Value)
					}
					// a&&a.name: a falsy argument is the result itself; a truthy
					// one is read through (primitives via their wrapper).
					name := arg
					if domTruthy(arg) {
						read, err := r.GetProperty(arg, str("name"))
						if err != nil {
							return vm.LiveValue{}, err
						}
						name = read
					}
					// The MEASURED state for this name, not a uniform "prompt".
					// Chrome reports background-sync, accelerometer and
					// payment-handler as "granted" without any user action, so a
					// uniform "prompt" reports something Chrome does not do.
					asked := ""
					if name.Object == nil && name.Primitive.Kind == vm.KindString {
						asked = name.Primitive.Str
					}
					if os.Getenv("LIVE_PERM_DEBUG") != "" {
						fmt.Fprintln(os.Stderr, "PERM", asked)
					}
					if message, unsupported := liveMeasuredPermissionNotSupported[asked]; unsupported {
						userVisible := false
						if arg.Object != nil {
							if v, err := arg.Object.Get(str("userVisibleOnly")); err == nil && domTruthy(v) {
								userVisible = true
							}
						}
						if !userVisible {
							return liveRejectDOMException(r, "NotSupportedError", message)
						}
					}
					if message, refused := liveMeasuredPermissionRejections[asked]; refused {
						// Chrome REJECTS these two names; answering with a state
						// would invent a capability it refuses to report.
						var thrown *vm.LiveThrown
						if !errors.As(r.Coercion.TypeError(message), &thrown) {
							return vm.LiveValue{}, fmt.Errorf("intrinsic TypeError unavailable")
						}
						return r.RejectedPromise(thrown.Value)
					}
					if liveMobilePermissionPending != nil && liveMobilePermissionPending(asked) {
						return r.NewPendingPromise()
					}
					// A real PermissionStatus (EventTarget-chained, getters on
					// the prototype, no own properties) when the factory is
					// installed; the old plain object only as a fallback.
					nameStr := asked
					if name.Object == nil && name.Primitive.Kind == vm.KindString {
						nameStr = name.Primitive.Str
					}
					state := livePermissionState(asked)
					if livePermissionStatusNew != nil {
						status, err := livePermissionStatusNew(nameStr, state)
						if err != nil {
							return vm.LiveValue{}, err
						}
						return r.FulfilledPromise(status)
					}
					status, err := build(domObj{{"state", state}}, path)
					if err != nil {
						return vm.LiveValue{}, err
					}
					if err = status.Object.Set(str("name"), name); err != nil {
						return vm.LiveValue{}, err
					}
					if err = status.Object.Set(str("onchange"), null); err != nil {
						return vm.LiveValue{}, err
					}
					return r.FulfilledPromise(status)
				}
				return vm.LiveValue{}, fmt.Errorf("unknown navigator fixture method kind %q", x.Kind)
			})
			return vm.LiveValue{Object: f}, err
		}
		return vm.LiveValue{}, fmt.Errorf("unsupported navigator fixture value %T", v)
	}
	return build
}

func domTruthy(v vm.LiveValue) bool {
	if v.Object != nil || v.Symbol != nil {
		return true
	}
	switch v.Primitive.Kind {
	case vm.KindBoolean:
		return v.Primitive.Bool
	case vm.KindNumber:
		return v.Primitive.Num != 0 && !math.IsNaN(v.Primitive.Num)
	case vm.KindString:
		return v.Primitive.Str != ""
	}
	return false
}
