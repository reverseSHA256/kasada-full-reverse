package main

// The declared fixture stack for a build-904 run, shared by the pure-Go runner
// and by the realm-gap harvest so both see the same realm. Its Node counterpart
// is assembled by -mode trace-live904 -scenario fingerprint, in this order.
import (
	"fmt"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type live904Fixtures struct {
	Record          func(string, []vm.LiveValue)
	Calls           *[]bootstrapHostCall
	Timers          *bootstrapTimerQueue
	CleanWindow     vm.LiveValue
	Realm           *live904RealmReport
	ProtoStubs      []string
	Listeners       *liveEventListeners
	WindowSurface   *liveWindowSurfaceReport
	CtorPrototypes  int
	MissingSurfaces map[string]bool
	NavigatorStubs  map[string]int
	PageGlobals     []string
	WindowAlign     *liveWindowAlignReport
	WindowSealed    []string
	Inventory       *live904InventoryReport
	EnumerableAlign *liveEnumerableAlignReport
	Locked          []string
}

func installLive904Fixtures(r *vm.LiveCoreRealm) (*live904Fixtures, error) {
	liveCapturedXHRs = nil
	// A decoder sweep creates several independent fixture stacks. Diagnostic
	// data belongs to the current run; otherwise a report can show sixteen
	// digests where the current realm actually made eight. Reset once here,
	// before either realm is created, rather than on each crypto installation.
	liveDigestInputs = nil
	liveMediaUnmeasured = map[string]int{}
	liveCanPlayTypeMisses = map[string]bool{}
	liveDOMParents = map[vm.LiveObject]vm.LiveObject{}
	calls := &[]bootstrapHostCall{}
	record := func(api string, args []vm.LiveValue) {
		*calls = append(*calls, bootstrapHostCall{api, append([]vm.LiveValue{}, args...)})
		if liveMobileHostCost != nil {
			liveHostCostMS += liveMobileHostCost(api, args)
		}
	}
	out := &live904Fixtures{Record: record, Calls: calls}
	// The declared global inventory goes FIRST, in the ORIGINAL for-in order:
	// the program reads the enumerated global list by index, so insertion order
	// is part of the fingerprint. The oracle.s own globals exist before its head
	// and fixtures run, so Go must mirror that sequence.
	// Browser-faithful host function sources: the program hashes them as a
	// tamper check, and the oracle now reports native source for every non-SDK
	// function, as a browser does.
	r.BrowserHostSources = true
	var err error
	// No Node-only globals: the oracle drops its own at the end of its head, so
	// both realms present a browser-shaped own-name list.
	if out.Inventory, err = installLive904GlobalInventory(r, record, false); err != nil {
		return nil, err
	}
	// Declare the IANA zone before creating the iframe, so both Date
	// constructors receive the same historical clock/zone input.
	if err = installLiveIntl(r, record); err != nil {
		return nil, err
	}
	// Node.s globalThis carries exactly one own symbol, Symbol.toStringTag with
	// the value "global" (a browser has "Window"). The program reads
	// Object.getOwnPropertySymbols(window), so the realm needs it.
	if _, err := r.Global.DefineOwnProperty(vm.LiveToStringTagKey(),
		vm.LiveProperty{Value: vm.LivePrimitive(vm.String("global")), Configurable: true}); err != nil {
		return nil, err
	}
	if err := r.InstallNodeBtoa(); err != nil {
		return nil, err
	}
	if err := r.EnableV8HeaderStack(); err != nil {
		return nil, err
	}
	// contentWindow as a real second realm: the program reads that window for
	// its own Object, document, navigator, screen and HTMLMediaElement, and
	// reports the page and iframe realms' enumerable globals in ltk.
	// One event loop for both realms: a same-origin iframe shares its page's
	// task queue, so the queue is created here and handed to both the second
	// realm and the page realm rather than each making a private one.
	//
	// Created BEFORE performance, because performance.now() now reads this
	// queue's clock. See below.
	out.Timers = &bootstrapTimerQueue{}
	// performance.now() reads the TIMER QUEUE's virtual clock, not a private
	// counter.
	//
	// It used to be `ticks++`, returning one more MILLISECOND on every call,
	// on a clock with no relation to the timer queue's. That is a measured
	// defect with a direct numerical consequence: the /fp page's inline script
	// binds `KPSDK.now = performance.now.bind(performance)`, the SDK measures
	// its own elapsed time as `KPSDK.now() - KPSDK.start`, and its master
	// budget is 1,500 ms (CLAUDE.md §1.3). The run performs **1,645** reads of
	// `now` in its first 400,000 steps alone — so the budget was exhausted by
	// the act of ASKING THE TIME, at around the 1,500th call, while the timers
	// doing the actual collection advanced a different clock entirely. A real
	// browser gives performance.now() and setTimeout one shared monotonic
	// clock.
	//
	// The sub-millisecond increment keeps the value STRICTLY increasing, which
	// a monotonic clock must be and which the old counter achieved by
	// accident: 1 microsecond per call, so 1,500 ms of budget now needs
	// 1.5 million calls rather than 1,500. Chrome's own performance.now has
	// microsecond resolution, so the granularity is browser-faithful too.
	timerClock := out.Timers
	subMS := 0.0
	if _, err := vm.InstallLivePerformance(r, func() (float64, error) {
		if liveStepClockOn() {
			return liveCoarsen(timerClock.now + liveStepOffsetMS()), nil
		}
		subMS += 0.001
		return timerClock.now + subMS, nil
	}); err != nil {
		return nil, err
	}
	cleanWindow, realmReport, err := installBootstrapIframeRealmHostWithTimers(
		r, record, true, true, out.Timers)
	if err != nil {
		return nil, err
	}
	out.Realm = realmReport
	_ = err
	out.CleanWindow = cleanWindow
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	parent, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return nil, err
	}
	post, err := r.NativeFunction("postMessage", 0, false, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		for _, a := range args {
			if a.Object != nil {
				return vm.LiveValue{}, fmt.Errorf("parent.postMessage object snapshot is not implemented")
			}
		}
		record("parent.postMessage", args)
		return vm.LivePrimitive(vm.Undefined()), nil
	})
	if err != nil {
		return nil, err
	}
	if err = parent.Set(str("postMessage"), vm.LiveValue{Object: post}); err != nil {
		return nil, err
	}
	if err = r.Global.Set(str("parent"), vm.LiveValue{Object: parent}); err != nil {
		return nil, err
	}
	if err = installBootstrapBrowserFixture(r, record); err != nil {
		return nil, err
	}
	if _, err = installBootstrapTimerFixtureInto(r, record, out.Timers); err != nil {
		return nil, err
	}
	if err = installBootstrapCryptoFixture(r, record); err != nil {
		return nil, err
	}
	if err = installBootstrapStreamFixture(r, record); err != nil {
		return nil, err
	}
	// After the inventory, so File redefines the existence-only stub in its own
	// slot and the global own-name order the program reads stays put.
	if err = installBootstrapFileFixture(r, record); err != nil {
		return nil, err
	}
	if err = installBootstrapWindowFixture(r, record); err != nil {
		return nil, err
	}
	if err = installBootstrapXHRFixture(r, record); err != nil {
		return nil, err
	}
	if err = installBootstrapDOMFixture(r, record, cleanWindow); err != nil {
		return nil, err
	}
	// navigator and screen as Chrome shapes them: prototype accessors, no own
	// properties on the instance. The program walks those descriptors.
	if out.ProtoStubs, err = installBootstrapBrowserProto(r, record); err != nil {
		return nil, err
	}
	// window.addEventListener and friends: Chrome reaches them through
	// EventTarget.prototype in the window chain, and the live KPSDK handshake is
	// listener-driven work the fixture could not register for at all.
	if out.Listeners, err = installBootstrapEventTarget(r, record); err != nil {
		return nil, err
	}

	// PermissionStatus needs EventTarget in its prototype chain, so it is built
	// here, right after EventTarget, and exposed through a package var the
	// permissions.query handler reads (livepermissionstatus.go).
	if livePermissionStatusNew, err = livePermissionStatusFactory(r, record); err != nil {
		return nil, err
	}
	// MediaQueryList shares the measured EventTarget prototype; install after
	// that chain exists, and before the existence-only window surface.
	if err = installLiveMatchMedia(r, record); err != nil {
		return nil, err
	}
	// HTMLMediaElement.canPlayType, Audio, window.chrome.app and
	// screen.orientation: the surfaces the program's own error report named.
	// screen must exist first, so this runs after the browser fixture.
	if err = installBootstrapMediaFixture(r, record); err != nil {
		return nil, err
	}
	// Every remaining own member of window Chrome reports, as declared stubs:
	// the fixture kept tripping over one missing name at a time (the latest was
	// window.open, read as window.open.toString() by the automation detector).
	// Installed LAST so no stub shadows a real fixture implementation.
	// AudioContext, OfflineAudioContext and Notification: the /tl envelope's
	// `ap` field is the audio probe and the `ch` path reads
	// Notification.permission. Both were existence-only stubs that threw.
	if err = installBootstrapAudioFixture(r, record); err != nil {
		return nil, err
	}
	if err = installLiveOfflineAudio(r, record); err != nil {
		return nil, err
	}
	// RTCPeerConnection: the probe sets onicecandidate and calls
	// createDataChannel("x"), and the window-surface stub returned undefined so
	// that call threw. Declared before the surface installer, which skips names
	// already present.
	if err = installLiveWebRTC(r, record); err != nil {
		return nil, err
	}
	// AbortController / AbortSignal: existence-only stubs that threw when
	// invoked. A collector constructs an AbortController and reads .signal, so
	// the stub broke it; installed before the surface aligner (which skips
	// present names) so the real value stays.
	if err = installLiveAbortController(r, record); err != nil {
		return nil, err
	}
	// WebGPU requestAdapter: resolved null before (a confirmed null collector,
	// go-promises steps 349,789/359,574). Installed after the browser proto so
	// navigator.gpu exists to overwrite.
	if err = installLiveWebGPU(r, record); err != nil {
		return nil, err
	}
	// Chrome's on-device AI constructors. Existence-only stubs made the program
	// take the `"Summarizer" in window` branch and then find no
	// `.availability` to bind, throwing the TypeError that also killed the Node
	// async oracle (remaining.md §2.31d). Installed BEFORE the enumerable
	// aligner, which leaves names already present alone.
	if err = installLiveAIAPIs(r, record); err != nil {
		return nil, err
	}
	// ImageData: an existence-only stub constructed an empty object, so the
	// putImageData/getImageData round-trip collector threw (§11.71).
	if err = installLiveImageData(r, record); err != nil {
		return nil, err
	}
	// fetch: REA's capture of the real /fp page shows the program fetching
	// https://cloudflare.com/cdn-cgi/trace and two blob: urls. It was an
	// existence-only stub, so those calls answered nothing.
	if err = installLiveFetch(r, record); err != nil {
		return nil, err
	}
	// speechSynthesis + navigator.keyboard: their absence killed the Node
	// oracle with an unhandled rejection, so this is a fixture gap confirmed on
	// two engines rather than a Go defect.
	if err = installLiveSpeechAndKeyboard(r, record); err != nil {
		return nil, err
	}
	if out.WindowSurface, err = installBootstrapWindowSurface(r, record); err != nil {
		return nil, err
	}
	// After the window surface, because these constructors have to exist
	// before they can be given a prototype, and before the alignment, which
	// only reorders own names.
	if out.CtorPrototypes, err = installLiveConstructorPrototypes(r); err != nil {
		return nil, err
	}
	// The surfaces the nullish-access attribution named. After the window
	// surface and the constructor prototypes, because it adds members to
	// objects both of those create.
	if out.MissingSurfaces, err = installLiveMissingSurfaces(r, record); err != nil {
		return nil, err
	}
	// The navigator/screen members that were declared stubs.
	if out.NavigatorStubs, err = installLiveNavigatorStubs(r, record); err != nil {
		return nil, err
	}
	// WebIDL init-dictionary reads for fetch/Request/InputEvent (rows 30/259/298).
	if err = liveBisect("idl", func() error { return installLiveWebIDLInits(r, record) }); err != nil {
		return nil, err
	}
	if err = linkLivePermissionsPrototype(r); err != nil {
		return nil, err
	}
	if err = installLiveViewport(r, record); err != nil {
		return nil, err
	}
	if err = liveBisect("coll", func() error { return linkLiveCollectionPrototypes(r) }); err != nil {
		return nil, err
	}
	// crypto/performance members on their interface prototypes, Chrome order.
	if err = liveBisect("iproto", func() error { return installLiveInterfacePrototypes(r) }); err != nil {
		return nil, err
	}
	// Framing seen from inside the /fp iframe: referrer, ancestorOrigins and
	// Document.prototype members (liveframecontext.go).
	if err = installLiveFrameContext(r, record); err != nil {
		return nil, err
	}
	// LAST: drop every own name Chrome does not have and reinstate the captured
	// ones in Chrome's order. The program reads both the own-name list and the
	// enumerable list by index, so the two realms have to agree on them.
	if out.WindowAlign, err = alignLiveWindowToChrome(r); err != nil {
		return nil, err
	}
	// AFTER the alignment: the alignment drops own names Chrome's measured
	// list does not have, and a page-created global is exactly that.
	if out.PageGlobals, err = installLivePageGlobals(r); err != nil {
		return nil, err
	}
	// Then the ENUMERABLE list, which is a different list and the one the SDK's
	// `ltk` check reads. With the second realm aligned, ltk's iframe entry
	// matched Chrome's exactly while the page entry still ended at KPSDK where
	// Chrome ends with TEMPORARY, PERSISTENT and the EventTarget methods. The
	// page realm's own global is passed as the frame reference for the indexed
	// frame names "0" and "1".
	//
	// The parent reference is the EMBEDDING window, which for the /fp document
	// is the Twitch page — NOT our second realm. Measured on an embedded /fp
	// (an iframe whose src is the /fp URL, read from its same-origin parent):
	// `top === window` is FALSE, and both `top` and `parent` are the embedding
	// window while `frameElement` is the iframe element. Passing cleanWindow
	// here, as the first version of this call did, pointed the page realm's
	// `top` at its OWN child iframe realm, which is backwards and is a
	// relationship no browser produces.
	//
	// `parent` already exists on the global (installed above with the
	// postMessage the SDK actually calls), so the alignment leaves its value
	// alone and only moves its position; this reference is what fills `top`.
	if out.EnumerableAlign, err = alignLiveRealmEnumerableGlobals(
		r, "page", chromeWindowEnumerableOrder, vm.LiveValue{Object: parent}); err != nil {
		return nil, err
	}
	if err = repositionLivePageGlobals(r, out.PageGlobals); err != nil {
		return nil, err
	}
	// Final own-name order. The enumerable alignment above deletes and
	// redefines enumerable globals (window, self, document, location...), which
	// moved them to the end: real Chrome lists "...webkitSpeechRecognitionEvent,
	// requestResize, webkitRequestFileSystem, webkitResolveLocalFileSystemURL"
	// last and Kasada reads length-5 (no-CDP oracle, evidence/2026-10-26/oracle/
	// xframe-names). Re-apply Chrome's own order, then the page-created globals.
	if _, err = alignLive904ObjectOrder(r, r.Global, "window", liveWindowAlignOrder()); err != nil {
		return nil, err
	}
	if err = repositionLivePageGlobals(r, out.PageGlobals); err != nil {
		return nil, err
	}
	if err = installLiveChromeToStringTags(r); err != nil {
		return nil, err
	}
	if err = r.SealGlobalValueProperties(); err != nil {
		return nil, err
	}
	// ABSOLUTELY LAST: restore Chrome's non-configurable descriptors. Nothing
	// may reposition a global after this point, because a non-configurable
	// property cannot be deleted and so cannot be moved.
	if out.Locked, err = lockLiveWindowNonConfigurable(r); err != nil {
		return nil, err
	}
	return out, nil
}

// live904MetadataKey reproduces the prelude's key: 28 characters of
// String.fromCharCode(97 + Math.floor(26 * Math.random())) from the realm's
// declared random source, which the Node oracle pins to the same constant.
func live904MetadataKey(r *vm.LiveCoreRealm) string {
	units := make([]byte, 28)
	for i := range units {
		units[i] = byte(97 + int(26*r.Random()))
	}
	return string(units)
}

// alignLive904GlobalOrder makes the Go realm enumerate its globals in the same
// order as the reference run. The 904 program does "for (var k in window)" and
// reads that list by index, so the order is a fingerprint signal, not an
// implementation detail. The order is a DECLARED input taken from the oracle
// trace; a browser profile would take it from a Chrome capture instead.
//
// Only enumerable own properties are touched, and each keeps its value,
// writability and configurability. Deleting and redefining in sequence is what
// fixes the order: ordinary objects enumerate in insertion order.
func alignLive904GlobalOrder(r *vm.LiveCoreRealm, order []string) ([]string, error) {
	return alignLive904ObjectOrder(r, r.Global, "window", order)
}

// alignLive904ObjectOrder applies a declared own-property order to any host
// object. The program reads Object.getOwnPropertyNames of the global and of
// document, navigator and friends and joins the result, so the order of each is
// a fingerprint signal.
func alignLive904ObjectOrder(r *vm.LiveCoreRealm, target vm.LiveOwnPropertyObject, label string, order []string) ([]string, error) {
	missing := []string{}
	for _, name := range order {
		key := vm.LivePrimitive(vm.String(name))
		property, present, err := target.OwnProperty(key)
		if err != nil {
			return nil, err
		}
		if !present {
			missing = append(missing, label+"."+name)
			continue
		}
		deleter, ok := target.(interface {
			Delete(vm.LiveValue) (bool, error)
		})
		if !ok {
			missing = append(missing, label+"."+name+":undeletable")
			continue
		}
		deleted, err := deleter.Delete(key)
		if err != nil {
			return nil, err
		}
		if !deleted {
			missing = append(missing, label+"."+name+":undeletable")
			continue
		}
		// An accessor is reinstated by its getter/setter handles, so nothing is
		// invoked while reordering.
		restored := vm.LiveProperty{
			Value: property.Value, Writable: property.Writable,
			Enumerable: property.Enumerable, Configurable: property.Configurable,
		}
		if property.Accessor {
			restored = vm.LiveProperty{Accessor: true, Getter: property.Getter, Setter: property.Setter,
				Enumerable: property.Enumerable, Configurable: property.Configurable}
		}
		if _, err = target.DefineOwnProperty(key, restored); err != nil {
			return nil, err
		}
	}
	return missing, nil
}
