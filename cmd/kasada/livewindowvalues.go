package main

// Measured values for the window accessors our realm answered with undefined.
//
// installBootstrapWindowSurface switches on the captured entry Kind and its
// `default` branch assigned `undefined`. Every `accessor`-kind entry therefore
// got undefined, which is 174 window properties — and the /tl row diff shows
// the cost directly: the real browser emits booleans and small integers where
// we emit nothing, and sixteen of our rows are
// `Cannot read properties of undefined` thrown by reading a random key off one
// of these.
//
// MEASURED in real headed Google Chrome 155.0.8059.85, navigator.webdriver
// false, ON THE LIVE ORIGIN https://sso.secureserver.net with
// isSecureContext true (evidence/2026-10-21/chrome-fp429/windowsurface.json).
// The live origin matters: `isSecureContext` is true there and false on
// about:blank, and `origin` is the origin's own string, so measuring anywhere
// else would record values this page does not have.
//
// Window GEOMETRY is deliberately NOT taken from this capture. screenX/screenY
// describe where that particular window happened to sit (22, 52) and
// inner/outer sizes describe how large it happened to be; they are facts about
// one window, not about this machine, and the declared fixture geometry stays
// authoritative so the whole geometry set remains self-consistent.
import "github.com/reverseSHA256/kasada-full-reverse/vm"

// liveWindowSelfReferences are the names that ARE the window object. Our realm
// answered undefined for all four, which is the most severe entry in the set:
// a page where `window.self` is undefined is not a page.
var liveWindowSelfReferences = []string{"frames", "self", "top", "window"}

// liveWindowNullValued are the names Chrome reports as null rather than
// undefined. `null` and `undefined` serialise identically inside a JSON array,
// so these do not by themselves change a row; they are recorded because the
// distinction is observable through typeof and `=== null`.
var liveWindowNullValued = []string{"fence", "frameElement", "opener"}

// liveWindowEventHandlerNames are the on* handlers. MEASURED: all 124 of them
// report null in Chrome and NONE reports undefined, so the fixture's undefined
// was wrong for every one.
var liveWindowEventHandlerNames = []string{"onabort", "onafterprint", "onanimationcancel", "onanimationend", "onanimationiteration", "onanimationstart", "onappinstalled", "onauxclick", "onbeforeinput", "onbeforeinstallprompt", "onbeforematch", "onbeforeprint", "onbeforetoggle", "onbeforeunload", "onbeforexrselect", "onblur", "oncancel", "oncanplay", "oncanplaythrough", "onchange", "onclick", "onclose", "oncommand", "oncontentvisibilityautostatechange", "oncontextlost", "oncontextmenu", "oncontextrestored", "oncuechange", "ondblclick", "ondevicemotion", "ondeviceorientation", "ondeviceorientationabsolute", "ondrag", "ondragend", "ondragenter", "ondragleave", "ondragover", "ondragstart", "ondrop", "ondurationchange", "onemptied", "onended", "onerror", "onfocus", "onformdata", "ongamepadconnected", "ongamepaddisconnected", "ongotpointercapture", "onhashchange", "oninput", "oninvalid", "onkeydown", "onkeypress", "onkeyup", "onlanguagechange", "onload", "onloadeddata", "onloadedmetadata", "onloadstart", "onlostpointercapture", "onmessage", "onmessageerror", "onmousedown", "onmouseenter", "onmouseleave", "onmousemove", "onmouseout", "onmouseover", "onmouseup", "onmousewheel", "onoffline", "ononline", "onpagehide", "onpagereveal", "onpageshow", "onpageswap", "onpause", "onplay", "onplaying", "onpointercancel", "onpointerdown", "onpointerenter", "onpointerleave", "onpointermove", "onpointerout", "onpointerover", "onpointerrawupdate", "onpointerup", "onpopstate", "onprogress", "onratechange", "onrejectionhandled", "onreset", "onresize", "onscroll", "onscrollend", "onscrollsnapchange", "onscrollsnapchanging", "onsearch", "onsecuritypolicyviolation", "onseeked", "onseeking", "onselect", "onselectionchange", "onselectstart", "onslotchange", "onstalled", "onstorage", "onsubmit", "onsuspend", "ontimeupdate", "ontoggle", "ontransitioncancel", "ontransitionend", "ontransitionrun", "ontransitionstart", "onunhandledrejection", "onunload", "onvolumechange", "onwaiting", "onwebkitanimationend", "onwebkitanimationiteration", "onwebkitanimationstart", "onwebkittransitionend", "onwheel"}

// liveWindowPrimitiveValues are the measured primitive values.
var liveWindowPrimitiveValues = map[string]vm.LiveValue{
	"closed":              vm.LivePrimitive(vm.Bool(false)),
	"credentialless":      vm.LivePrimitive(vm.Bool(false)),
	"crossOriginIsolated": vm.LivePrimitive(vm.Bool(false)),
	"isSecureContext":     vm.LivePrimitive(vm.Bool(true)),
	"name":                vm.LivePrimitive(vm.String("")),
	"offscreenBuffering":  vm.LivePrimitive(vm.Bool(true)),
	"origin":              vm.LivePrimitive(vm.String("https://sso.secureserver.net")),
	"originAgentCluster":  vm.LivePrimitive(vm.Bool(true)),
	"pageXOffset":         vm.LivePrimitive(vm.Number(0.0)),
	"pageYOffset":         vm.LivePrimitive(vm.Number(0.0)),
	"screenLeft":          vm.LivePrimitive(vm.Number(22.0)),
	"screenTop":           vm.LivePrimitive(vm.Number(52.0)),
	"screenX":             vm.LivePrimitive(vm.Number(22.0)),
	"screenY":             vm.LivePrimitive(vm.Number(52.0)),
	"scrollX":             vm.LivePrimitive(vm.Number(0.0)),
	"scrollY":             vm.LivePrimitive(vm.Number(0.0)),
	"status":              vm.LivePrimitive(vm.String("")),
}

// liveWindowHostObjects are the names holding a host object, with the class
// Chrome's Object.prototype.toString reports and the constructor name. A
// tagged ordinary object is enough for a read of an arbitrary key to return
// undefined instead of throwing, which is the defect being fixed; it does not
// claim to implement any of these interfaces.
var liveWindowHostObjects = map[string][2]string{
	"caches":                   {"[object CacheStorage]", "CacheStorage"},
	"cookieStore":              {"[object CookieStore]", "CookieStore"},
	"crashReport":              {"[object CrashReportContext]", "CrashReportContext"},
	"customElements":           {"[object CustomElementRegistry]", "CustomElementRegistry"},
	"documentPictureInPicture": {"[object DocumentPictureInPicture]", "DocumentPictureInPicture"},
	"external":                 {"[object External]", "External"},
	"history":                  {"[object History]", "History"},
	"indexedDB":                {"[object IDBFactory]", "IDBFactory"},
	"launchQueue":              {"[object LaunchQueue]", "LaunchQueue"},
	"localStorage":             {"[object Storage]", "Storage"},
	"locationbar":              {"[object BarProp]", "BarProp"},
	"menubar":                  {"[object BarProp]", "BarProp"},
	"navigation":               {"[object Navigation]", "Navigation"},
	"personalbar":              {"[object BarProp]", "BarProp"},
	"scheduler":                {"[object Scheduler]", "Scheduler"},
	"scrollbars":               {"[object BarProp]", "BarProp"},
	"sessionStorage":           {"[object Storage]", "Storage"},
	"statusbar":                {"[object BarProp]", "BarProp"},
	"styleMedia":               {"[object StyleMedia]", "Object"},
	"toolbar":                  {"[object BarProp]", "BarProp"},
	"trustedTypes":             {"[object TrustedTypePolicyFactory]", "TrustedTypePolicyFactory"},
	"viewport":                 {"[object Viewport]", "Viewport"},
	"visualViewport":           {"[object VisualViewport]", "VisualViewport"},
}
