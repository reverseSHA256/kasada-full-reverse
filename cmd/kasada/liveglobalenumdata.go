package main

// MEASURED on REAL headed Google Chrome 155.0.8059.85 — the browser installed
// on this machine, and the build liveChromeUA claims — driven by
// `-mode live-chrome-measure` over a pure-Go CDP client, on the real live /fp
// document at k.twitchcdn.net.
//
// TWO CORRECTIONS ARE BAKED INTO THIS FILE. Both were my errors.
//
// 1. PROVENANCE. The first version was captured through the chrome-devtools
//    MCP, which runs **Google Chrome for Testing 152.0.7977.82** with
//    `--enable-automation --headless=new --disable-extensions`. That browser
//    reports `navigator.webdriver: true`, a `HeadlessChrome/152.0.0.0` user
//    agent, and a `userAgentData.brands` list with **no "Google Chrome" entry**
//    at all. It is a different browser, three versions older, flagged as
//    automated — and it disagrees with real Chrome on exactly the things this
//    file records. Per CLAUDE.md, only the real application is measured.
//
// 2. OWN vs INHERITED. The first version stored the `for...in` list and the
//    alignment installed every one of its names as an OWN property of the
//    global. That is wrong: `for...in` walks the prototype chain. MEASURED on
//    real Chrome, of the 247 names `for...in` yields, **six are inherited**:
//
//        TEMPORARY, PERSISTENT                  <- Window.prototype
//        addEventListener, dispatchEvent,
//        removeEventListener, when              <- EventTarget.prototype
//
//    (prototype chain: Window -> EventTarget -> EventTarget -> Object). Only
//    **241-242** names are own enumerable, and `Object.keys(window)` ends at
//    `KPSDK`. Installing the inherited six as own properties made
//    `getOwnPropertyNames(window)` wrong, and the own-name alignment then
//    stripped them again — visible in a run as
//    `window_align.removed_not_in_chrome: [addEventListener, dispatchEvent,
//    removeEventListener]`.
//
//    So the list below is `Object.keys` order — OWN ENUMERABLE only. The six
//    inherited names are in chromeWindowForInInheritedTail and must be
//    supplied by the prototypes (installBootstrapEventTarget already puts the
//    EventTarget four there), never as own properties.
//
// Headless CfT 152 vs real Chrome 155, same page, same script:
//
//	                        headless 152   real 155
//	for...in globals                 245        247
//	own enumerable globals             -        242
//	own property names             1,235      1,239
//	speechSynthesis voices           180        199
//	navigator.webdriver             true      false
//
// The two realms' relationship survived both corrections, which is why one
// list is stored: the iframe list is the page list minus the page-only names,
// and real Chrome again reported nothing present in the iframe and absent from
// the page.
//
// CAVEAT: the page-only names are the indexed child frames plus KPSDK, and the
// NUMBER of indexed frames is timing-dependent — however many iframes the SDK
// has created when the measurement runs. Headless showed "0","1"; real Chrome
// showed "0","1","2","3". It is NOT a fixed constant, so the iframe derivation
// drops digit-only names by SHAPE, and the counts below are what this capture
// saw.

var chromeWindowEnumerableOrder = []string{
	"0", "1", "2", "3",
	"window", "self", "document", "name",
	"location", "customElements", "history", "navigation",
	"locationbar", "menubar", "personalbar", "scrollbars",
	"statusbar", "toolbar", "status", "closed",
	"frames", "length", "top", "opener",
	"parent", "frameElement", "navigator", "origin",
	"external", "screen", "innerWidth", "innerHeight",
	"scrollX", "pageXOffset", "scrollY", "pageYOffset",
	"visualViewport", "screenX", "screenY", "outerWidth",
	"outerHeight", "devicePixelRatio", "onpagereveal", "event",
	"clientInformation", "screenLeft", "screenTop", "styleMedia",
	"onsearch", "onappinstalled", "onbeforeinstallprompt", "onabort",
	"onbeforeinput", "onbeforematch", "onbeforetoggle", "onblur",
	"oncancel", "oncanplay", "oncanplaythrough", "onchange",
	"onclick", "onclose", "oncommand", "oncontentvisibilityautostatechange",
	"oncontextlost", "oncontextmenu", "oncontextrestored", "oncuechange",
	"ondblclick", "ondrag", "ondragend", "ondragenter",
	"ondragleave", "ondragover", "ondragstart", "ondrop",
	"ondurationchange", "onemptied", "onended", "onerror",
	"onfocus", "onformdata", "oninput", "oninvalid",
	"onkeydown", "onkeypress", "onkeyup", "onload",
	"onloadeddata", "onloadedmetadata", "onloadstart", "onmousedown",
	"onmouseenter", "onmouseleave", "onmousemove", "onmouseout",
	"onmouseover", "onmouseup", "onmousewheel", "onpause",
	"onplay", "onplaying", "onprogress", "onratechange",
	"onreset", "onresize", "onscroll", "onscrollend",
	"onsecuritypolicyviolation", "onseeked", "onseeking", "onselect",
	"onslotchange", "onstalled", "onsubmit", "onsuspend",
	"ontimeupdate", "ontoggle", "onvolumechange", "onwaiting",
	"onwebkitanimationend", "onwebkitanimationiteration", "onwebkitanimationstart", "onwebkittransitionend",
	"onwheel", "onauxclick", "ongotpointercapture", "onlostpointercapture",
	"onpointerdown", "onpointermove", "onpointerup", "onpointercancel",
	"onpointerover", "onpointerout", "onpointerenter", "onpointerleave",
	"onselectstart", "onselectionchange", "onanimationcancel", "onanimationend",
	"onanimationiteration", "onanimationstart", "ontransitionrun", "ontransitionstart",
	"ontransitionend", "ontransitioncancel", "onbeforexrselect", "onafterprint",
	"onbeforeprint", "onbeforeunload", "onhashchange", "onlanguagechange",
	"onmessage", "onmessageerror", "onoffline", "ononline",
	"onpagehide", "onpageshow", "onpopstate", "onrejectionhandled",
	"onstorage", "onunhandledrejection", "onunload", "isSecureContext",
	"crossOriginIsolated", "scheduler", "performance", "trustedTypes",
	"crypto", "indexedDB", "localStorage", "sessionStorage",
	"alert", "atob", "blur", "btoa",
	"cancelAnimationFrame", "cancelIdleCallback", "captureEvents", "clearInterval",
	"clearTimeout", "close", "confirm", "createImageBitmap",
	"fetch", "find", "focus", "getComputedStyle",
	"getSelection", "matchMedia", "moveBy", "moveTo",
	"open", "postMessage", "print", "prompt",
	"queueMicrotask", "releaseEvents", "reportError", "requestAnimationFrame",
	"requestIdleCallback", "resizeBy", "resizeTo", "scroll",
	"scrollBy", "scrollTo", "setInterval", "setTimeout",
	"stop", "structuredClone", "webkitCancelAnimationFrame", "webkitRequestAnimationFrame",
	"chrome", "crashReport", "cookieStore", "ondevicemotion",
	"ondeviceorientation", "ondeviceorientationabsolute", "onpointerrawupdate", "caches",
	"documentPictureInPicture", "fetchLater", "getScreenDetails", "queryLocalFonts",
	"showDirectoryPicker", "showOpenFilePicker", "showSaveFilePicker", "originAgentCluster",
	"viewport", "onpageswap", "credentialless", "fence",
	"launchQueue", "speechSynthesis", "onscrollsnapchange", "onscrollsnapchanging",
	"ongamepadconnected", "ongamepaddisconnected", "requestResize", "webkitRequestFileSystem",
	"webkitResolveLocalFileSystemURL", "KPSDK",
}

var chromeWindowEnumerablePageOnly = []string{"0", "1", "2", "3", "KPSDK"}

var chromeWindowForInInheritedTail = []string{"TEMPORARY", "PERSISTENT", "addEventListener", "dispatchEvent", "removeEventListener", "when"}

const (
	chromeWindowEnumerableCount = 242
	chromeIframeEnumerableCount = 237
	chromeWindowOwnNamesCount   = 1240
	chromeIframeOwnNamesCount   = 1235
)

// chromeIframeEnumerableOrder derives the iframe realm's OWN-ENUMERABLE list
// by removing the page-only names, preserving order. Digit-only names are
// dropped by SHAPE, not by value, because the frame count varies with when the
// measurement is taken.
func chromeIframeEnumerableOrder() []string {
	drop := map[string]bool{}
	for _, name := range chromeWindowEnumerablePageOnly {
		drop[name] = true
	}
	out := make([]string, 0, len(chromeWindowEnumerableOrder))
	for _, name := range chromeWindowEnumerableOrder {
		if drop[name] || liveAllDigits(name) {
			continue
		}
		out = append(out, name)
	}
	return out
}

// chromeIframeGlobalValues are the MEASURED values of the iframe realm's
// globals that are not supplied by a fixture, so the alignment installs a real
// value instead of a blanket `undefined`.
//
// This matters beyond tidiness. Every `on*` handler on a real window is
// **null**, not undefined, so `typeof w.onabort` is "object" in a browser and
// would have been "undefined" here — a difference the program can read
// directly. Likewise `contentWindow.window` must be the contentWindow itself;
// an undefined stub there is not a small inaccuracy.
//
// Measured on a fresh same-origin iframe in the live /fp page:
//
//	window, self, frames  -> the contentWindow ITSELF
//	top, parent           -> the page window
//	frameElement          -> the iframe element
//	length 0, closed false, name "", status ""
//	origin                -> the page's origin
//	isSecureContext true, crossOriginIsolated false, originAgentCluster true
//	TEMPORARY 0, PERSISTENT 1
//	scrollX/scrollY/pageXOffset/pageYOffset/screenX/screenY -> 0
//	onabort (and every on* handler) -> null
//	styleMedia [object StyleMedia], visualViewport [object VisualViewport],
//	locationbar [object BarProp]
//
// The bar props and the two viewport objects are recorded as plain objects so
// `typeof` is right; their own members (BarProp.visible) were NOT measured and
// are deliberately not invented.
var chromeIframeGlobalValues = map[string]any{
	"length": 0.0, "closed": false, "name": "", "status": "",
	"isSecureContext": true, "crossOriginIsolated": false, "originAgentCluster": true,
	"TEMPORARY": 0.0, "PERSISTENT": 1.0,
	"scrollX": 0.0, "scrollY": 0.0, "pageXOffset": 0.0, "pageYOffset": 0.0,
	"screenX": 0.0, "screenY": 0.0, "screenLeft": 0.0, "screenTop": 0.0,
}

// chromeIframeSelfReferences name the globals that must point at the realm's
// OWN global object.
var chromeIframeSelfReferences = []string{"window", "self", "frames"}

// chromeIframeParentReferences name the globals that must point at the PAGE
// realm's global.
var chromeIframeParentReferences = []string{"top", "parent"}

// chromeIframeBarProps are the objects whose `typeof` must be "object".
var chromeIframeBarProps = []string{"locationbar", "menubar", "personalbar",
	"scrollbars", "statusbar", "toolbar", "styleMedia", "visualViewport"}
