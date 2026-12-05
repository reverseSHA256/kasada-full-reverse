package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// A declared dependency fixture, not a DOM implementation. Its div setter
// supplies one iframe, appendChild attaches that exact object, and contentWindow
// exposes a fresh Node-vm JSON namespace. TextEncoder is the deliberately
// failing next host dependency. No historical object or payload is replayed.
const bootstrapIframeReferenceHost = `var hostStepCount=null;var hostEvents=[],attached=false,cleanJSON=require("node:vm").runInNewContext("JSON"),iframe={style:{display:""}},children=[];
var cleanWindow={};Object.defineProperty(cleanWindow,"JSON",{enumerable:true,configurable:true,get:function(){hostEvents.push({api:"realm.JSON",args:[]});return cleanJSON}});
Object.defineProperty(cleanWindow,"TextEncoder",{enumerable:true,configurable:true,get:function(){hostEvents.push({api:"realm.TextEncoder",args:[]});throw new TypeError("declared TextEncoder host boundary")}});
Object.defineProperty(iframe,"contentWindow",{enumerable:true,configurable:true,get:function(){hostEvents.push({api:"iframe.contentWindow",args:[]});return attached?cleanWindow:null}});
globalThis.document={body:{appendChild:function(node){hostEvents.push({api:"body.appendChild",args:[wire(node)]});if(node!==iframe)throw new TypeError("unexpected fixture node");attached=true;return node}},createElement:function(tag){hostEvents.push({api:"document.createElement",args:[wire(tag)]});if(tag!=="div")throw new TypeError("unsupported fixture element");var div={};Object.defineProperty(div,"innerHTML",{enumerable:true,configurable:true,set:function(value){hostEvents.push({api:"div.innerHTML",args:[wire(value)]});if(typeof value!=="string")throw new TypeError("unsupported fixture markup");children=[iframe]}});Object.defineProperty(div,"children",{enumerable:true,configurable:true,get:function(){hostEvents.push({api:"div.children",args:[]});return children}});return div}};`

func liveBootstrapIframeProbes(input, reference, out, at string) error {
	return liveBootstrapKernelProfileProbes(input, reference, out, at, true, true)
}

type bootstrapHostCall struct {
	API  string
	Args []vm.LiveValue
}

func installBootstrapIframeProfileHost(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue), encoderAvailable bool) (vm.LiveValue, error) {
	value, _, err := installBootstrapIframeRealmHost(r, record, encoderAvailable, false)
	return value, err
}

// installBootstrapIframeHost builds the iframe fixture. With secondRealm set,
// contentWindow is a FRESH REALM global aligned to the original engine's own
// fresh realm (live904cleanrealmdata.go) plus the browser-only globals an
// iframe window carries, instead of the two-property stub the 522 probes used.
// The program reads contentWindow as a realm, so the stub was reported by its
// own leak checks.
func installBootstrapIframeRealmHost(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue), encoderAvailable, secondRealm bool) (vm.LiveValue, *live904RealmReport, error) {
	return installBootstrapIframeRealmHostWithTimers(r, record, encoderAvailable, secondRealm, nil)
}

// installBootstrapIframeRealmHostWithTimers is the same, with the page realm's
// timer queue so the second realm's setTimeout/setInterval enqueue onto it. A
// real iframe's contentWindow has timers; ours had none, so the `t` collector's
// contentWindow.setInterval read undefined and the collection aborted before
// `t`, `v` and `w` (remaining.md §1.6).
// liveSecondRealms marks realms created as the program's own iframe window.
var liveSecondRealms = map[*vm.LiveCoreRealm]bool{}

func installBootstrapIframeRealmHostWithTimers(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue),
	encoderAvailable, secondRealm bool, timers *bootstrapTimerQueue) (vm.LiveValue, *live904RealmReport, error) {
	if encoderAvailable {
		if err := r.UseNodeTextEncoderProfile(); err != nil {
			return vm.LiveValue{}, nil, err
		}
	}
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	undef := vm.LivePrimitive(vm.Undefined())
	object := func() (*vm.LiveOrdinaryObject, error) {
		return vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	}
	function := func(name string, length float64, body func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)) (vm.LiveValue, error) {
		f, err := r.NativeFunction(name, length, false, body)
		return vm.LiveValue{Object: f}, err
	}
	accessor := func(o *vm.LiveOrdinaryObject, key string, get, set vm.LiveValue) error {
		_, err := o.DefineOwnProperty(str(key), vm.LiveProperty{Accessor: true, Getter: get, Setter: set, Enumerable: true, Configurable: true})
		return err
	}
	// Global insertion order is observable through getOwnPropertyNames, so the
	// second realm leaves NaN/Infinity/undefined configurable until the declared
	// fresh-realm order has been applied, then seals them.
	clean, err := vm.NewLiveCoreRealmWith(vm.LiveCoreRealmOptions{DeferGlobalValueSeal: secondRealm})
	if err != nil {
		return vm.LiveValue{}, nil, err
	}
	liveSecondRealms[clean] = true
	// Both windows observe the same host clock. After Math.imul let the 904
	// data decoder proceed, its iframe new Date() hit the explicit nil-clock
	// boundary. Keep the iframe's own Date constructor and supply the same
	// advancing time input that the page realm already declares.
	clean.Now = r.Now
	clean.DateLocation, clean.DateZoneName = r.DateLocation, r.DateZoneName
	// One event loop for both realms: a same-origin iframe shares the page's
	// single microtask queue, exactly as it shares the timer queue (§1.6).
	// Without this, promises created in the second realm (notably the iframe
	// contentWindow's navigator.permissions.query chain) enqueue their
	// reactions on a queue the run never drains, so they never settle, the
	// permissions Promise.allSettled never fulfils, and the collector promise B
	// never settles -> /tl is never posted (the midi / top-level-storage-access
	// permission promises were among the 5 never-settled).
	clean.SetJobHost(r)
	var cleanWindow vm.LiveObject
	var realmReport *live904RealmReport
	if secondRealm {
		// contentWindow IS the second realm's global. Its own names and
		// descriptor flags are aligned to the original engine's fresh realm, so
		// Object.keys(contentWindow) is empty exactly as it is there, and
		// contentWindow.Object / .JSON are that realm's own intrinsics.
		// A browser's iframe window carries TextEncoder; the engine's fresh
		// realm does not, so it is declared with a browser descriptor (own,
		// writable, NON-enumerable, configurable) on both sides, BEFORE the
		// order is applied so it takes its declared place in the own-name list.
		// The program reads Error().stack from the second realm and indexOf()s it,
		// and asks that realm for host-function sources, so the second realm needs
		// the same V8 stack profile and browser-faithful native sources the page
		// realm has.
		clean.BrowserHostSources = true
		if err = clean.EnableV8HeaderStack(); err != nil {
			return vm.LiveValue{}, nil, err
		}
		appended := []string{}
		if encoderAvailable {
			if _, err = clean.Global.DefineOwnProperty(str("TextEncoder"),
				vm.LiveProperty{Value: vm.LiveValue{Object: r.TextEncoder},
					Writable: true, Configurable: true}); err != nil {
				return vm.LiveValue{}, nil, err
			}
			appended = append(appended, "TextEncoder")
		}
		// The program reads contentWindow.navigator, .screen and .location and
		// compares them with the page realm's, so the second realm gets the same
		// declared browser surface from the same table. Sorted, as the generated
		// JS installs them, so both realms' own-name order is the same.
		if err = installBootstrapBrowserFixture(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		if _, err = installBootstrapBrowserProto(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		if _, err = installBootstrapEventTarget(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		// The iframe realm runs the SAME fingerprint collectors as the page
		// realm, including WebRTC, WebGPU requestAdapter and AbortController.
		// Without these, the second-realm collectors resolved null/undefined
		// (requestAdapter null, AbortController-invoked throw, RTC
		// localDescription null), which is what kept the iframe collection —
		// Promise B — from completing. navigator.gpu already exists here from
		// the browser proto, so WebGPU overwrites its requestAdapter.
		if err = installLiveWebRTC(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		if err = installLiveAbortController(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		if err = installLiveWebGPU(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		// window.open: the page realm has it and this realm did not, which is
		// the `bas` check's TypeError read from operands at step 104584
		// (liveiframeopen.go). The window surface that declares it is installed
		// on the main realm only.
		// Element: the program reads `contentWindow.Element.prototype`, which
		// is how unpatched natives are obtained from a fresh same-origin
		// iframe. See installLiveIframeElement.
		if err = installLiveIframeElement(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		if err = installLiveIframeWindowOpen(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		// navigator.keyboard: the page realm has it and this realm did not, so
		// `nmq.navigator.keyboard` read NULL and a collector resolved
		// `undefined` on the falsy branch (remaining.md §7y). A same-origin
		// iframe's navigator carries it in Chrome exactly as the page's does.
		if err = installLiveNavigatorKeyboard(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		// spd reads getOwnPropertyDescriptor(window, "innerWidth") and friends on
		// THIS realm's window, where Chrome keeps them as own enumerable
		// accessors, so the second realm needs them too.
		if err = installBootstrapWindowFixture(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		// The program reads contentWindow.HTMLMediaElement and the second realm's
		// chrome, so the same declared media surface goes in here too.
		if err = installBootstrapMediaFixture(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		if err = installBootstrapAudioFixture(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		if err = installLiveOfflineAudio(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		// crypto.subtle and CompressionStream: a same-origin iframe window has
		// its own Web Crypto and Streams, and the second-realm fingerprint
		// collectors hash their canvas/audio bytes with crypto.subtle.digest
		// and gzip with CompressionStream exactly as the page realm does. The
		// page realm installs these (live904fixtures.go); the second realm did
		// NOT, so those collectors' digest awaited `undefined`, resolved null,
		// and the iframe collection never completed -> Promise B never settled
		// -> no /tl body (the user's "canvas/audio collectors resolve null").
		if err = installBootstrapCryptoFixture(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		if err = installBootstrapStreamFixture(clean, record); err != nil {
			return vm.LiveValue{}, nil, err
		}
		// Request is supplied by Chrome in both the page and iframe realms. The
		// fresh Go realm has no browser Request constructor, so declare the
		// constructor before applying the same measured prototype shape used by
		// the page realm. The payload contains this getter signature twice.
		request, requestErr := clean.NativeFunction("Request", 1, true,
			func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				return vm.LiveValue{}, clean.Coercion.TypeError("Failed to construct 'Request': 1 argument required")
			})
		if requestErr != nil {
			return vm.LiveValue{}, nil, requestErr
		}
		requestPrototype, requestErr := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: clean.ObjectPrototype}, clean.Coercion)
		if requestErr != nil {
			return vm.LiveValue{}, nil, requestErr
		}
		if _, requestErr = request.DefineOwnProperty(str("prototype"), vm.LiveProperty{
			Value: vm.LiveValue{Object: requestPrototype}, Writable: true}); requestErr != nil {
			return vm.LiveValue{}, nil, requestErr
		}
		if _, requestErr = clean.Global.DefineOwnProperty(str("Request"), vm.LiveProperty{
			Value: vm.LiveValue{Object: request}, Writable: true, Configurable: true}); requestErr != nil {
			return vm.LiveValue{}, nil, requestErr
		}
		if _, requestErr = installLiveConstructorPrototypes(clean); requestErr != nil {
			return vm.LiveValue{}, nil, requestErr
		}
		// The program reads contentWindow.document.body and
		// contentWindow.document.createElement. A nested frame inside the second
		// realm resolves to that realm's own window, which is what a same-origin
		// about:blank frame gives.
		// Timers, onto the page realm's queue: one event loop for both realms.
		if timers != nil {
			if _, err = installBootstrapTimerFixtureInto(clean, record, timers); err != nil {
				return vm.LiveValue{}, nil, err
			}
		}
		if err = installBootstrapDOMFixture(clean, record, vm.LiveValue{Object: clean.Global}); err != nil {
			return vm.LiveValue{}, nil, err
		}
		// In the order the fixtures above install them, which is the order the
		// oracle's own-name list ends up in.
		browser := []string{
			"location",
			// clientInformation is installed immediately after navigator, in
			// both hosts, because it IS that same object in Chrome.
			"Navigator", "navigator", "clientInformation", "Screen", "screen",
			"addEventListener", "dispatchEvent", "removeEventListener",
			"devicePixelRatio", "innerHeight", "innerWidth", "outerHeight", "outerWidth", "URL",
			// URL, XMLHttpRequest and Worker are non-enumerable here, as in Chrome,
			// but they are still own names and still need their slot in the order.
			"HTMLMediaElement", "Audio", "chrome",
			"AudioContext", "OfflineAudioContext", "Notification",
			// DataTransfer is a real window global in a same-origin iframe realm,
			// and the program reads a File's name back through it.
			// The timer globals are enumerable window members in Chrome, so
			// their slot in the own-name order is observable.
			"setTimeout", "setInterval", "clearTimeout", "clearInterval",
			"document", "getComputedStyle",
			// requestIdleCallback/cancelIdleCallback are enumerable window
			// members in Chrome, so their slot in the order is observable.
			"requestIdleCallback", "cancelIdleCallback",
			"Worker", "DataTransfer", "FontFace",
			// crypto, Blob, CompressionStream and Response are real window
			// globals a same-origin iframe carries; the second-realm canvas/
			// audio collectors need crypto.subtle.digest and CompressionStream,
			// so they are installed (above) and declared here. Their exact slot
			// in a real iframe's own-name order is not knowable without a
			// browser, so they are appended, like the other browser-only names.
			"crypto", "Blob", "CompressionStream", "Response", "Request",
			// RTCPeerConnection / AbortController / AbortSignal: real iframe
			// window globals, installed above so the second-realm WebRTC and
			// abort collectors stop resolving null/throwing.
			"RTCPeerConnection", "AbortController", "AbortSignal",
			// Element: a real iframe window carries it, and the program reads
			// its prototype out of the fresh realm.
			"Element",
			// open: a real contentWindow carries window.open, and the `bas`
			// check reads its toString from BOTH realms (liveiframeopen.go).
			"open"}
		appended = append(appended, browser...)
		allowed := map[string]bool{"TextEncoder": true}
		for _, name := range browser {
			allowed[name] = true
		}
		if realmReport, err = alignLive904CleanRealm(clean, record,
			allowed, appended...); err != nil {
			return vm.LiveValue{}, realmReport, err
		}
		// Drop what Node's realm facility has and Chrome's iframe does not.
		if _, err = removeChromeAbsentRealmNames(clean); err != nil {
			return vm.LiveValue{}, realmReport, err
		}
		// Chrome's non-enumerable interface objects the fresh realm lacks.
		if err = liveBisect("ifr", func() error { _, e := installLiveIframeChromeSurface(clean, record); return e }); err != nil {
			return vm.LiveValue{}, realmReport, err
		}
		if err = linkLivePermissionsPrototype(clean); err != nil {
			return vm.LiveValue{}, realmReport, err
		}
		if err = liveBisect("coll", func() error { return linkLiveCollectionPrototypes(clean) }); err != nil {
			return vm.LiveValue{}, realmReport, err
		}
		// LAST: align this realm's ENUMERABLE globals to Chrome's measured
		// iframe list. The SDK's `ltk` check reads exactly this list from both
		// realms, and before this it got ten fixture-order names here where a
		// real contentWindow gives 242 (remaining.md §2.3).
		if liveIframeEnumerableAlign, err = alignLiveRealmEnumerableGlobals(
			clean, "iframe", chromeIframeEnumerableOrder(), vm.LiveValue{Object: r.Global}); err != nil {
			return vm.LiveValue{}, realmReport, err
		}
		// After alignment: it creates the BarProp stubs this fills.
		if err = installLiveViewport(clean, record); err != nil {
			return vm.LiveValue{}, realmReport, err
		}
		if err = alignLiveIframeOwnOrder(clean); err != nil {
			return vm.LiveValue{}, realmReport, err
		}
		if err = installLiveChromeToStringTags(clean); err != nil {
			return vm.LiveValue{}, realmReport, err
		}
		cleanWindow = clean.Global
	} else {
		stub, err := object()
		if err != nil {
			return vm.LiveValue{}, nil, err
		}
		cleanWindow = stub
		jsonGetter, err := function("get", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("realm.JSON", nil)
			return vm.LiveValue{Object: clean.JSON}, nil
		})
		if err != nil {
			return vm.LiveValue{}, nil, err
		}
		if err = accessor(stub, "JSON", jsonGetter, undef); err != nil {
			return vm.LiveValue{}, nil, err
		}
		encoderGetter, err := function("get", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("realm.TextEncoder", nil)
			if encoderAvailable {
				return vm.LiveValue{Object: r.TextEncoder}, nil
			}
			return vm.LiveValue{}, r.Coercion.TypeError("declared TextEncoder host boundary")
		})
		if err != nil {
			return vm.LiveValue{}, nil, err
		}
		if err = accessor(stub, "TextEncoder", encoderGetter, undef); err != nil {
			return vm.LiveValue{}, nil, err
		}
	}
	iframe, err := object()
	if err != nil {
		return vm.LiveValue{}, nil, err
	}
	style, err := object()
	if err != nil {
		return vm.LiveValue{}, nil, err
	}
	if err = style.Set(str("display"), str("")); err != nil {
		return vm.LiveValue{}, nil, err
	}
	if err = iframe.Set(str("style"), vm.LiveValue{Object: style}); err != nil {
		return vm.LiveValue{}, nil, err
	}
	attached := false
	windowGetter, err := function("get", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		record("iframe.contentWindow", nil)
		if !attached {
			return vm.LivePrimitive(vm.Null()), nil
		}
		return vm.LiveValue{Object: cleanWindow}, nil
	})
	if err != nil {
		return vm.LiveValue{}, nil, err
	}
	if err = accessor(iframe, "contentWindow", windowGetter, undef); err != nil {
		return vm.LiveValue{}, nil, err
	}
	children, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
	if err != nil {
		return vm.LiveValue{}, nil, err
	}
	create, err := function("createElement", 1, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		tag := undef
		if len(args) > 0 {
			tag = args[0]
		}
		record("document.createElement", []vm.LiveValue{tag})
		if tag.Object != nil || tag.Symbol != nil || tag.Primitive.Kind != vm.KindString || tag.Primitive.Str != "div" {
			return vm.LiveValue{}, r.Coercion.TypeError("unsupported fixture element")
		}
		div, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		setter, err := function("set", 1, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
			value := undef
			if len(args) > 0 {
				value = args[0]
			}
			record("div.innerHTML", []vm.LiveValue{value})
			if value.Object != nil || value.Symbol != nil || value.Primitive.Kind != vm.KindString {
				return vm.LiveValue{}, r.Coercion.TypeError("unsupported fixture markup")
			}
			next, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 1)
			if err != nil {
				return vm.LiveValue{}, err
			}
			if _, err = next.DefineOwnProperty(str("0"), vm.LiveProperty{Value: vm.LiveValue{Object: iframe}, Writable: true, Enumerable: true, Configurable: true}); err != nil {
				return vm.LiveValue{}, err
			}
			children = next
			return undef, nil
		})
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = accessor(div, "innerHTML", undef, setter); err != nil {
			return vm.LiveValue{}, err
		}
		getter, err := function("get", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("div.children", nil)
			return vm.LiveValue{Object: children}, nil
		})
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = accessor(div, "children", getter, undef); err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: div}, nil
	})
	if err != nil {
		return vm.LiveValue{}, nil, err
	}
	appendChild, err := function("appendChild", 1, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		node := undef
		if len(args) > 0 {
			node = args[0]
		}
		record("body.appendChild", []vm.LiveValue{node})
		if node.Object != iframe {
			return vm.LiveValue{}, r.Coercion.TypeError("unexpected fixture node")
		}
		attached = true
		return node, nil
	})
	if err != nil {
		return vm.LiveValue{}, nil, err
	}
	body, err := object()
	if err != nil {
		return vm.LiveValue{}, nil, err
	}
	if err = body.Set(str("appendChild"), appendChild); err != nil {
		return vm.LiveValue{}, nil, err
	}
	document, err := object()
	if err != nil {
		return vm.LiveValue{}, nil, err
	}
	if err = document.Set(str("body"), vm.LiveValue{Object: body}); err != nil {
		return vm.LiveValue{}, nil, err
	}
	if err = document.Set(str("createElement"), create); err != nil {
		return vm.LiveValue{}, nil, err
	}
	return vm.LiveValue{Object: cleanWindow}, realmReport,
		r.Global.Set(str("document"), vm.LiveValue{Object: document})
}

func verifyNodeOnlyBootstrap(out string) error {
	mb, err := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil {
		return err
	}
	var profile struct {
		EncoderAvailable bool `json:"encoder_available"`
		ParentHost       bool `json:"parent_host"`
	}
	if err = json.Unmarshal(mb, &profile); err != nil {
		return err
	}
	var baseline map[string]any
	steps := 0
	hashes := map[string]string{}
	for _, variant := range []string{"baseline", "traced"} {
		name := "node-" + variant + ".json"
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			return err
		}
		hashes[name] = digest(b)
		var report struct {
			Results []struct {
				Name             string
				Equivalent       bool
				Baseline, Traced map[string]any
				Steps            []json.RawMessage
			}
		}
		if err = json.Unmarshal(b, &report); err != nil {
			return err
		}
		if len(report.Results) != 1 {
			return fmt.Errorf("Node bootstrap profile result count mismatch")
		}
		r := report.Results[0]
		if r.Name != "original-bootstrap" || !r.Equivalent || !reflect.DeepEqual(r.Baseline, r.Traced) {
			return fmt.Errorf("Node bootstrap repeated terminal mismatch")
		}
		if variant == "baseline" {
			if len(r.Steps) != 0 {
				return fmt.Errorf("Node bootstrap baseline was instrumented")
			}
			baseline = r.Baseline
		} else {
			if len(r.Steps) == 0 || !reflect.DeepEqual(baseline, r.Traced) {
				return fmt.Errorf("Node bootstrap instrumentation changes terminal fields")
			}
			steps = len(r.Steps)
		}
		missing, err := os.ReadFile(filepath.Join(out, "goja-"+variant+"-unavailable.json"))
		if err != nil {
			return err
		}
		var availability struct {
			Available bool
			Error     string
		}
		if err = json.Unmarshal(missing, &availability); err != nil {
			return err
		}
		if availability.Available || availability.Error == "" {
			return fmt.Errorf("missing declared goja host unavailability evidence")
		}
		hashes["goja-"+variant+"-unavailable.json"] = digest(missing)
	}
	if !profile.EncoderAvailable && baseline["error"] != "error:TypeError" {
		return fmt.Errorf("Node iframe probe did not stop with its declared host exception")
	}
	events, ok := baseline["host_events"].([]any)
	if !ok || len(events) == 0 {
		return fmt.Errorf("Node iframe host events missing")
	}
	last, ok := events[len(events)-1].(map[string]any)
	if !ok || (!profile.EncoderAvailable && last["api"] != "realm.TextEncoder") {
		return fmt.Errorf("Node iframe probe did not reach the declared TextEncoder dependency")
	}
	limitation := "Only the declared Node-vm realm host profile is verified. goja and QJS do not supply that require-based host. Fresh JSON was provided but its getter was not reached before TextEncoder. This dependency fixture is not browser DOM/realm completion or SDK/header execution."
	if profile.EncoderAvailable {
		limitation = "Declared iframe fixture supplies outer Node TextEncoder and fresh Node-vm JSON. Compare terminal error and host events to identify the next dependency; no browser/clean-realm or SDK completion is established."
		if baseline["error"] == "fixture-step-limit" || (!profile.ParentHost && steps >= 20000) || steps >= 500000 {
			return fmt.Errorf("encoder bootstrap exceeded its trace bound")
		}
	}
	return writeJSON(filepath.Join(out, "runtime-verification.json"), map[string]any{"available_runtimes": []string{"node"}, "goja_host_available": false, "baseline_matches_traced": true, "steps": steps, "runtime_sha256": hashes, "terminal_error": baseline["error"], "encoder_available": profile.EncoderAvailable, "last_host_event": last["api"], "limitation": limitation})
}

// Declared top-level parent window fixture. postMessage records a structural
// own-data snapshot of each argument without invoking accessors, then returns
// undefined. Not a browser Window, origin check or message delivery.
const bootstrapParentReferenceHost = `function hostSnapshot(v,depth){if(v===null||(typeof v!=="object"&&typeof v!=="function"))return wire(v);if(typeof v==="function")return {kind:"function"};if(depth>8)return {kind:"depth-limit"};var proto=Object.getPrototypeOf(v),out={kind:Array.isArray(v)?"array":proto===Object.prototype?"object":proto===null?"null-prototype":"exotic",properties:[]};Reflect.ownKeys(v).forEach(function(k){var d=Object.getOwnPropertyDescriptor(v,k);out.properties.push({key:typeof k==="symbol"?{kind:"symbol"}:wire(k),enumerable:d.enumerable,accessor:!("value"in d),value:"value"in d?hostSnapshot(d.value,depth+1):undefined})});return out}
Error.stackTraceLimit=0;
// Property access, not the bare identifier: a later top-level let/const in the
// composed script puts the name in a temporal dead zone, so even
// typeof process throws ReferenceError here.
(function(){var p=globalThis.process;if(p&&p.on)p.on("unhandledRejection",function(e){p.stderr.write("post-report unhandled rejection: "+String(e)+"\n")})})();
var hostClock=0;Object.defineProperty(Object.getPrototypeOf(performance),"now",{value:function now(){if(this!==performance)throw new TypeError("Illegal invocation");hostClock+=1;return hostClock},writable:true,enumerable:true,configurable:true});
globalThis.parent={postMessage:function(){hostEvents.push({api:"parent.postMessage",args:Array.prototype.map.call(arguments,function(a){return hostSnapshot(a,0)})})}};`
