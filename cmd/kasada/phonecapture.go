package main

// -mode phone-capture: measure a REAL phone browser without CDP.
//
// The Mac serves one page on the LAN; the user opens it BY HAND in the phone's
// own Chrome; the page measures itself and POSTs JSON back. No DevTools, no
// USB debugging, no automation flag. Each probe section is posted on its own,
// so one failing API cannot lose the rest.
//
// Two listeners: plain HTTP on -input (default :8777) and HTTPS with a
// throwaway self-signed certificate on the next port. A plain-HTTP LAN origin
// is NOT a secure context, and Chrome hides secure-context-only interfaces
// there (userAgentData, navigator.gpu, storage, battery, ...), which would
// make the window own-name list wrong. Measure over HTTPS; every section
// records isSecureContext so an insecure capture can never pass as a clean
// one.
//
// PUT /upload?name=<file> stores a file sent from the phone (the
// chrome://net-export log) under -out.
import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var phoneCaptureNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,80}$`)

func phoneCapture(listen, out string) error {
	if listen == "" || listen == "source/p.js" {
		listen = ":8777"
	}
	if out == "" {
		return fmt.Errorf("-out must be a directory outside the repo")
	}
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	host, portText, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return err
	}
	page, err := phoneCapturePage()
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, page)
	})
	// An empty same-origin document for the iframe realm probe.
	mux.HandleFunc("/blank", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<!doctype html><html><head></head><body></body></html>")
	})
	save := func(w http.ResponseWriter, r *http.Request, suffix string) {
		name := r.URL.Query().Get("name")
		if !phoneCaptureNameRE.MatchString(name) {
			http.Error(w, "bad name", http.StatusBadRequest)
			return
		}
		path := filepath.Join(out, name+suffix)
		file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		n, err := io.Copy(file, r.Body)
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		fmt.Printf("%s saved %s (%d B) from %s tls=%v\n", time.Now().Format("15:04:05"), path, n, r.RemoteAddr, r.TLS != nil)
		_, _ = io.WriteString(w, "ok")
	}
	mux.HandleFunc("/result", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		// The request headers the phone sent are themselves a measurement:
		// client hints and their names, as net/http received them.
		if r.URL.Query().Get("name") == "identity" {
			_ = writeJSON(filepath.Join(out, "request-headers.json"), map[string]any{
				"tls": r.TLS != nil, "proto": r.Proto, "headers": r.Header})
		}
		save(w, r, ".json")
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut && r.Method != http.MethodPost {
			http.Error(w, "PUT only", http.StatusMethodNotAllowed)
			return
		}
		save(w, r, "")
	})
	certificate, err := phoneCaptureCertificate()
	if err != nil {
		return err
	}
	plain := &http.Server{Addr: listen, Handler: mux}
	secure := &http.Server{Addr: net.JoinHostPort(host, strconv.Itoa(port+1)), Handler: mux,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}}}
	fmt.Printf("phone-capture: results -> %s\n", out)
	for _, ip := range phoneCaptureLANAddresses() {
		fmt.Printf("  open on the phone:  https://%s:%d/   (tap through the certificate warning)\n", ip, port+1)
		fmt.Printf("  insecure fallback:  http://%s:%d/\n", ip, port)
	}
	failed := make(chan error, 2)
	go func() { failed <- plain.ListenAndServe() }()
	go func() { failed <- secure.ListenAndServeTLS("", "") }()
	return <-failed
}

func phoneCaptureLANAddresses() []string {
	found := []string{}
	addresses, _ := net.InterfaceAddrs()
	for _, address := range addresses {
		if network, ok := address.(*net.IPNet); ok && !network.IP.IsLoopback() && network.IP.To4() != nil {
			found = append(found, network.IP.String())
		}
	}
	return found
}

// phoneCaptureCertificate makes a one-run self-signed certificate naming
// every LAN address, so the only warning the phone shows is "unknown issuer".
func phoneCaptureCertificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "phone-capture"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	for _, ip := range phoneCaptureLANAddresses() {
		template.IPAddresses = append(template.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// phoneCapturePage renders the page. The probe lists come from the desktop
// tables, so the phone is asked exactly the questions the desktop answered.
func phoneCapturePage() (string, error) {
	canPlay := make([]string, 0, len(chromeCanPlayType))
	for mime := range chromeCanPlayType {
		canPlay = append(canPlay, mime)
	}
	sort.Strings(canPlay)
	glSeen := map[int]bool{}
	for id := range liveGLRealStrings {
		glSeen[id] = true
	}
	for id := range liveGLRealNumbers {
		glSeen[id] = true
	}
	for id := range liveGLRealArrays {
		glSeen[id] = true
	}
	glIDs := make([]int, 0, len(glSeen))
	for id := range glSeen {
		glIDs = append(glIDs, id)
	}
	sort.Ints(glIDs)
	fonts := []string{}
	for family := range liveFontsPresent {
		fonts = append(fonts, family)
	}
	for family := range liveFontsAbsent {
		fonts = append(fonts, family)
	}
	sort.Strings(fonts)
	lists, err := json.Marshal(map[string]any{"canPlay": canPlay, "gl": glIDs, "fonts": fonts,
		"desktopUA": liveChromeUA})
	if err != nil {
		return "", err
	}
	return strings.Replace(phoneCaptureHTML, "/*LISTS*/null", string(lists), 1), nil
}

const phoneCaptureHTML = `<!doctype html>
<html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>capture</title>
<style>
body{font:15px/1.4 system-ui,sans-serif;margin:16px;background:#111;color:#eee}
button,input{font:inherit;padding:12px 16px;margin:6px 0;border-radius:8px;border:1px solid #555;background:#222;color:#eee;width:100%;box-sizing:border-box}
pre{white-space:pre-wrap;word-break:break-all;background:#000;padding:10px;border-radius:8px;font-size:12px}
.bad{color:#f66}.good{color:#6f6}
</style></head><body>
<h3>Phone capture</h3>
<div id="ctx"></div>
<button id="go">1. Measure this phone</button>
<p>2. NetLog file from chrome://net-export:</p>
<input type="file" id="file">
<button id="send">Upload NetLog</button>
<pre id="log"></pre>
<script>
var LISTS = /*LISTS*/null;
var logEl = document.getElementById("log");
function log(s){ logEl.textContent += s + "\n"; }
document.getElementById("ctx").innerHTML = window.isSecureContext
  ? '<b class="good">secure: true</b>'
  : '<b class="bad">secure: false — open the https:// address instead, values here are incomplete</b>';

function desc(o, k){
  try{
    var d = Object.getOwnPropertyDescriptor(o, k);
    if(!d) return null;
    return {enumerable: !!d.enumerable, writable: !!d.writable, configurable: !!d.configurable,
            accessor: ("get" in d) || ("set" in d), get: d.get ? String(d.get) : ""};
  }catch(e){ return {error: String(e)}; }
}
function picked(o){
  var out = {}; if(!o) return out;
  Object.getOwnPropertyNames(o).forEach(function(k){ out[k] = desc(o, k); });
  return out;
}
function chain(o){
  var out = [], p = o, guard = 0;
  while(p && guard++ < 20){
    var name = "";
    try{ name = Object.prototype.toString.call(p) + "|" + (p.constructor && p.constructor.name); }catch(e){ name = "throw:" + e; }
    out.push(name); p = Object.getPrototypeOf(p);
  }
  return out;
}
function forIn(o){ var out = []; for(var k in o) out.push(k); return out; }
function shape(o){
  return Object.getOwnPropertyNames(o).map(function(n){
    var row = {n: n};
    try{
      var d = Object.getOwnPropertyDescriptor(o, n);
      row.e = !!d.enumerable; row.w = !!d.writable; row.c = !!d.configurable;
      row.a = ("get" in d) || ("set" in d);
      if(!row.a){
        var v = d.value; row.t = typeof v;
        if(typeof v === "function"){ row.fname = v.name; row.flen = v.length; }
        row.tag = Object.prototype.toString.call(v);
      } else { row.t = "accessor"; }
    }catch(e){ row.error = String(e); }
    return row;
  });
}
function values(o, names){
  var out = {};
  names.forEach(function(k){ try{ var v = o[k]; out[k] = (typeof v === "function") ? "[function]" : v; }catch(e){ out[k] = "throw:" + e; } });
  return out;
}
function plain(v, depth){
  depth = depth || 0;
  if(v === null || v === undefined) return v === undefined ? "[undefined]" : null;
  var t = typeof v;
  if(t === "number" || t === "string" || t === "boolean") return v;
  if(t === "bigint") return "bigint:" + v;
  if(t === "function") return "[function]";
  if(depth > 3) return "[deep]";
  if(Array.isArray(v) || ArrayBuffer.isView(v)) return Array.prototype.slice.call(v, 0, 64).map(function(x){ return plain(x, depth+1); });
  var out = {};
  for(var k in v){ try{ out[k] = plain(v[k], depth+1); }catch(e){ out[k] = "throw:" + e; } }
  return out;
}
async function post(name, value){
  var body = JSON.stringify({ua: navigator.userAgent, secure: window.isSecureContext,
    href: location.href, at: new Date().toISOString(), value: value});
  var r = await fetch("/result?name=" + encodeURIComponent(name), {method: "POST", body: body});
  log((r.ok ? "sent  " : "FAIL  ") + name + "  " + body.length + " B");
}
function timeout(p, ms){
  return Promise.race([p, new Promise(function(res){ setTimeout(function(){ res("[timeout " + ms + "ms]"); }, ms); })]);
}

var probes = {};

probes["identity"] = async function(){
  var n = navigator, out = {};
  out.navigator = values(n, ["userAgent","appVersion","appName","appCodeName","product","productSub","vendor","vendorSub",
    "platform","language","languages","hardwareConcurrency","deviceMemory","maxTouchPoints","webdriver","pdfViewerEnabled",
    "cookieEnabled","doNotTrack","onLine","globalPrivacyControl"]);
  out.pluginsLen = n.plugins ? n.plugins.length : -1;
  out.mimeTypesLen = n.mimeTypes ? n.mimeTypes.length : -1;
  if(n.userAgentData){
    out.uaData = {brands: n.userAgentData.brands, mobile: n.userAgentData.mobile, platform: n.userAgentData.platform};
    try{
      out.uaDataHigh = await timeout(n.userAgentData.getHighEntropyValues(["architecture","bitness","brands","formFactors",
        "fullVersionList","mobile","model","platform","platformVersion","uaFullVersion","wow64"]), 4000);
    }catch(e){ out.uaDataHigh = "throw:" + e; }
  } else out.uaData = "[absent]";
  var c = n.connection;
  out.connection = c ? values(c, ["type","effectiveType","rtt","downlink","downlinkMax","saveData"]) : "[absent]";
  try{ var b = await timeout(n.getBattery(), 3000);
    out.battery = (typeof b === "string") ? b : values(b, ["charging","level","chargingTime","dischargingTime"]);
  }catch(e){ out.battery = "throw:" + e; }
  try{ out.storage = plain(await timeout(n.storage.estimate(), 3000)); }catch(e){ out.storage = "throw:" + e; }
  try{ out.persisted = await timeout(n.storage.persisted(), 3000); }catch(e){ out.persisted = "throw:" + e; }
  out.memory = performance.memory ? values(performance.memory, ["jsHeapSizeLimit","totalJSHeapSize","usedJSHeapSize"]) : "[absent]";
  out.window = values(window, ["devicePixelRatio","innerWidth","innerHeight","outerWidth","outerHeight","screenX","screenY",
    "screenLeft","screenTop","pageXOffset","pageYOffset","scrollX","scrollY","isSecureContext","crossOriginIsolated","origin","name"]);
  out.visualViewport = window.visualViewport ? values(visualViewport, ["width","height","scale","offsetLeft","offsetTop","pageLeft","pageTop"]) : "[absent]";
  out.screen = values(screen, ["width","height","availWidth","availHeight","availLeft","availTop","colorDepth","pixelDepth","isExtended"]);
  out.orientation = screen.orientation ? values(screen.orientation, ["type","angle"]) : "[absent]";
  out.documentElement = values(document.documentElement, ["clientWidth","clientHeight","scrollWidth","scrollHeight"]);
  out.touch = {ontouchstart: "ontouchstart" in window, TouchEvent: typeof window.TouchEvent, Touch: typeof window.Touch,
    createTouch: typeof document.createTouch, ondeviceorientation: "ondeviceorientation" in window, ondevicemotion: "ondevicemotion" in window};
  try{ document.createEvent("TouchEvent"); out.touch.createEvent = true; }catch(e){ out.touch.createEvent = String(e); }
  var media = {};
  ["(pointer: coarse)","(pointer: fine)","(pointer: none)","(any-pointer: coarse)","(any-pointer: fine)","(hover: hover)","(hover: none)",
   "(any-hover: hover)","(any-hover: none)","(prefers-color-scheme: dark)","(prefers-color-scheme: light)","(prefers-reduced-motion: reduce)",
   "(prefers-contrast: more)","(prefers-reduced-transparency: reduce)","(forced-colors: active)","(inverted-colors: inverted)",
   "(color-gamut: srgb)","(color-gamut: p3)","(color-gamut: rec2020)","(dynamic-range: high)","(video-dynamic-range: high)",
   "(display-mode: browser)","(display-mode: standalone)","(orientation: portrait)","(orientation: landscape)","(monochrome)",
   "(update: fast)","(scripting: enabled)"].forEach(function(q){ media[q] = matchMedia(q).matches; });
  out.matchMedia = media;
  out.intl = {tz: Intl.DateTimeFormat().resolvedOptions(), number: Intl.NumberFormat().resolvedOptions(),
    tzOffset: new Date().getTimezoneOffset(), dateString: new Date(0).toString(), locale: new Date(0).toLocaleString()};
  var perms = {};
  for(var name of ["geolocation","notifications","camera","microphone","persistent-storage","midi","clipboard-read","clipboard-write",
      "accelerometer","gyroscope","magnetometer","background-sync","payment-handler","storage-access","window-management","local-fonts",
      "idle-detection","screen-wake-lock","display-capture","nfc","push","bluetooth"]){
    try{ perms[name] = (await timeout(navigator.permissions.query({name: name}), 2000)).state; }catch(e){ perms[name] = "throw:" + e; }
  }
  out.permissions = perms;
  try{ out.mediaDevices = (await timeout(navigator.mediaDevices.enumerateDevices(), 3000)).map(function(d){ return {kind: d.kind, label: d.label, id: d.deviceId.length, group: d.groupId.length}; }); }catch(e){ out.mediaDevices = "throw:" + e; }
  try{ out.keyboard = navigator.keyboard ? "[present]" : "[absent]"; }catch(e){ out.keyboard = "throw:" + e; }
  out.presence = {};
  ["chrome","Notification","SharedWorker","Worker","ServiceWorker","RTCPeerConnection","OffscreenCanvas","WebAssembly","SharedArrayBuffer",
   "BarcodeDetector","ContactsManager","NDEFReader","Serial","HID","USB","Bluetooth","PaymentRequest","PushManager","showOpenFilePicker",
   "EyeDropper","Summarizer","LanguageModel","LanguageDetector","Translator","Writer","Rewriter","Proofreader","speechSynthesis",
   "webkitSpeechRecognition","SpeechRecognition","DeviceOrientationEvent","DeviceMotionEvent","Accelerometer","Gyroscope","AbsoluteOrientationSensor",
   "PressureObserver","IdleDetector","FontData","queryLocalFonts","getScreenDetails","documentPictureInPicture","launchQueue","external",
   "webkitRequestFileSystem","openDatabase","CompressionStream","GPU","XRSystem","WakeLock","VirtualKeyboard","Ink","Scheduler","TaskController",
   "CookieStore","cookieStore","credentialless","requestIdleCallback","AudioContext","webkitAudioContext","OfflineAudioContext","MediaRecorder",
   "ImageCapture","PictureInPictureWindow","PresentationRequest","RemotePlayback","orientation","onorientationchange","Android","ReactNativeWebView"
  ].forEach(function(k){ out.presence[k] = k in window; });
  out.navPresence = {};
  ["gpu","usb","hid","serial","bluetooth","share","canShare","vibrate","contacts","wakeLock","xr","virtualKeyboard","ink","scheduling","login",
   "credentials","clipboard","mediaSession","mediaCapabilities","locks","storageBuckets","managed","windowControlsOverlay","devicePosture",
   "setAppBadge","getInstalledRelatedApps","getGamepads","requestMIDIAccess","keyboard","presentation","userActivation","protectedAudience",
   "deprecatedRunAdAuctionEnforcesKAnonymity","joinAdInterestGroup","getUserMedia","webkitGetUserMedia","javaEnabled","registerProtocolHandler"
  ].forEach(function(k){ out.navPresence[k] = k in navigator; });
  out.history = history.length;
  out.chrome = window.chrome ? {own: Object.getOwnPropertyNames(chrome), keys: Object.keys(chrome)} : "[absent]";
  out.notification = window.Notification ? Notification.permission : "[absent]";
  out.error = (function(){ try{ null.x; }catch(e){ return {message: e.message, stack: String(e.stack).slice(0, 400), limit: Error.stackTraceLimit}; } })();
  out.math = {tan: Math.tan(-1e300), sinh: Math.sinh(1), expm1: Math.expm1(1), acosh: Math.acosh(1e300), pow: Math.pow(Math.PI, -100)};
  out.timing = {resolution: (function(){ var a = performance.now(), b = a, i = 0; while(b === a && i++ < 1e6) b = performance.now(); return b - a; })(),
    timeOrigin: performance.timeOrigin, navType: performance.getEntriesByType("navigation").map(function(e){ return e.type; })};
  return out;
};

probes["style-and-media"] = async function(){
  var style = document.createElement("invalidElement").style;
  var out = {ua: navigator.userAgent, styleOwn: Object.keys(style), styleNames: Object.getOwnPropertyNames(style).length};
  var v = document.createElement("video"), a = document.createElement("audio");
  out.canPlay = {};
  LISTS.canPlay.forEach(function(m){ out.canPlay[m] = {v: v.canPlayType(m), a: a.canPlayType(m)}; });
  out.canPlayExact = {};
  ['video/mp4; codecs="avc1.42E01E"','video/mp4; codecs="avc1.42E01E, mp4a.40.2"','video/mp4; codecs="hev1.1.6.L93.B0"','video/mp4; codecs="hvc1.1.6.L93.B0"',
   'video/mp4; codecs="av01.0.01M.08"','video/webm; codecs="vp8"','video/webm; codecs="vp9"','video/webm; codecs="vp8, vorbis"','video/webm; codecs="av01.0.01M.08"',
   'video/ogg; codecs="theora"','video/ogg; codecs="theora, vorbis"','video/3gpp; codecs="mp4v.20.8, samr"','video/x-matroska; codecs="theora"',
   'video/mp2t; codecs="avc1.42E01E"','audio/mp4; codecs="mp4a.40.2"','audio/mp4; codecs="flac"','audio/mp4; codecs="opus"','audio/ogg; codecs="vorbis"',
   'audio/ogg; codecs="opus"','audio/ogg; codecs="flac"','audio/webm; codecs="opus"','audio/webm; codecs="vorbis"','audio/wav; codecs="1"','audio/wav; codecs="0"',
   'audio/wav; codecs="2"','audio/mpeg; codecs="mp3"','audio/x-m4a; codecs="mp4a.40.2"','audio/flac','application/vnd.apple.mpegurl','application/x-mpegURL'
  ].forEach(function(m){ out.canPlayExact[m] = {v: v.canPlayType(m), a: a.canPlayType(m)}; });
  if(window.MediaSource){ out.mseTypes = {}; Object.keys(out.canPlayExact).forEach(function(m){ try{ out.mseTypes[m] = MediaSource.isTypeSupported(m); }catch(e){ out.mseTypes[m] = "throw:" + e; } }); }
  else out.mseTypes = "[absent]";
  try{ v.canPlayType.call({}, "video/mp4"); out.canPlayForeign = "no throw"; }catch(e){ out.canPlayForeign = String(e); }
  if(window.chrome){
    var ck = {own: Object.getOwnPropertyNames(chrome), enumerable: Object.keys(chrome), descriptor: desc(window, "chrome")};
    if(chrome.app){ ck.app = {own: Object.getOwnPropertyNames(chrome.app), enumerable: Object.keys(chrome.app)};
      try{ ck.app.isInstalled = chrome.app.isInstalled; ck.app.InstallState = chrome.app.InstallState; ck.app.RunningState = chrome.app.RunningState;
        ck.app.getDetails = String(chrome.app.getDetails); ck.app.getIsInstalled = String(chrome.app.getIsInstalled); ck.app.runningState = String(chrome.app.runningState); }catch(e){ ck.app.error = String(e); } }
    ["csi","loadTimes","runtime","webstore"].forEach(function(k){ ck["has_" + k] = k in chrome; });
    out.chromeKeys = ck;
  } else out.chromeKeys = "[absent]";
  if(screen.orientation) out.orientation = {type: screen.orientation.type, angle: screen.orientation.angle,
    own: Object.getOwnPropertyNames(screen.orientation), proto: Object.getOwnPropertyNames(Object.getPrototypeOf(screen.orientation))};
  return out;
};

probes["window-shape"] = async function(){
  var out = {ua: navigator.userAgent};
  out.window = {ownOrder: Object.getOwnPropertyNames(window), keys: Object.keys(window), forIn: forIn(window),
    symbols: Object.getOwnPropertySymbols(window).map(String), chain: chain(window), shape: shape(window)};
  var wp = Object.getPrototypeOf(window);
  out.windowProto = {own: Object.getOwnPropertyNames(wp), picked: picked(wp)};
  var wpp = Object.getPrototypeOf(wp);
  out.windowProperties = wpp ? {own: Object.getOwnPropertyNames(wpp).length, tag: Object.prototype.toString.call(wpp)} : null;
  out.windowOwnPicked = picked(window);
  out.note = "page defines LISTS, logEl, log, desc, picked, chain, forIn, shape, values, plain, post, timeout, probes, run; the iframe realm below is clean";
  var frame = document.createElement("iframe");
  frame.src = "/blank"; frame.style.display = "none";
  await new Promise(function(res){ frame.onload = res; document.body.appendChild(frame); });
  var w = frame.contentWindow;
  out.iframe = {ownOrder: w.Object.getOwnPropertyNames(w), keys: w.Object.keys(w), forIn: forIn(w),
    symbols: w.Object.getOwnPropertySymbols(w).map(String), chain: chain(w), shape: shape(w)};
  out.iframeDocument = {own: Object.getOwnPropertyNames(w.document), keys: Object.keys(w.document), forIn: forIn(w.document)};
  var protos = {};
  ["Navigator","Screen","Document","HTMLDocument","Element","HTMLElement","Node","EventTarget","Window","Location","History","Performance",
   "HTMLCanvasElement","CanvasRenderingContext2D","WebGLRenderingContext","WebGL2RenderingContext","HTMLMediaElement","HTMLVideoElement",
   "HTMLIFrameElement","HTMLInputElement","XMLHttpRequest","Storage","NetworkInformation","BatteryManager","StorageManager","Permissions",
   "MediaDevices","SpeechSynthesis","Keyboard","GPU","GPUAdapter","NavigatorUAData","ScreenOrientation","VisualViewport","Crypto","SubtleCrypto",
   "RTCPeerConnection","AudioContext","OfflineAudioContext","BaseAudioContext","Notification","Touch","TouchEvent","TouchList","DataTransfer",
   "FontFace","FontFaceSet","Intl","Promise","Function","Object","Array","Error","Math","JSON","Reflect","Symbol","Worker","Blob","File","URL",
   "CSSStyleDeclaration","PluginArray","MimeTypeArray","Plugin","MimeType","UserActivation","DeviceOrientationEvent","DeviceMotionEvent"
  ].forEach(function(name){
    var ctor = w[name]; if(ctor === undefined){ protos[name] = "[absent]"; return; }
    var row = {type: typeof ctor, own: Object.getOwnPropertyNames(ctor)};
    if(ctor.prototype) row.proto = Object.getOwnPropertyNames(ctor.prototype);
    protos[name] = row;
  });
  out.protos = protos;
  frame.remove();
  return out;
};

probes["navigator-screen"] = async function(){
  var np = Object.getPrototypeOf(navigator), sp = Object.getPrototypeOf(screen), out = {ua: navigator.userAgent};
  out.navigator = {own: Object.getOwnPropertyNames(navigator), keys: Object.keys(navigator), forIn: forIn(navigator),
    protoOwn: Object.getOwnPropertyNames(np), picked: picked(np), chain: chain(navigator), webdriver: navigator.webdriver,
    pluginsLen: navigator.plugins.length, mimeTypesLen: navigator.mimeTypes.length};
  out.navigator.plugins = Array.prototype.map.call(navigator.plugins, function(p){ return {name: p.name, filename: p.filename, description: p.description, length: p.length}; });
  out.navigator.mimeTypes = Array.prototype.map.call(navigator.mimeTypes, function(m){ return {type: m.type, suffixes: m.suffixes, description: m.description}; });
  var screenValues = {};
  forIn(screen).forEach(function(k){ var v = screen[k]; if(typeof v === "number" || typeof v === "boolean") screenValues[k] = v; });
  out.screen = {own: Object.getOwnPropertyNames(screen), keys: Object.keys(screen), forIn: forIn(screen),
    protoOwn: Object.getOwnPropertyNames(sp), picked: picked(sp), values: screenValues};
  out.location = {own: Object.getOwnPropertyNames(location), keys: Object.keys(location)};
  out.document = {own: Object.getOwnPropertyNames(document), keys: Object.keys(document),
    values: values(document, ["compatMode","characterSet","contentType","visibilityState","hidden","readyState","designMode","dir","referrer",
      "fullscreenEnabled","pictureInPictureEnabled","cookie","hasFocus"])};
  try{ out.document.hasFocus = document.hasFocus(); }catch(e){}
  out.html = {children: Array.prototype.map.call(document.documentElement.children, function(c){ return c.tagName; })};
  return out;
};

probes["webgl"] = async function(){
  var out = {};
  ["webgl2","webgl","experimental-webgl"].forEach(function(kind){
    var canvas = document.createElement("canvas"), gl = null, row = {};
    try{ gl = canvas.getContext(kind); }catch(e){ row.error = String(e); }
    if(!gl){ out[kind] = row.error ? row : "[null]"; return; }
    row.params = {};
    LISTS.gl.forEach(function(id){ try{ row.params[id] = plain(gl.getParameter(id)); }catch(e){ row.params[id] = "throw:" + e; } });
    // Every numeric constant on the context, so nothing the program may ask is missing.
    row.allParams = {};
    for(var name in gl){
      var id = gl[name];
      if(typeof id !== "number" || name !== name.toUpperCase()) continue;
      try{ var v = gl.getParameter(id); if(v !== null && gl.getError() === 0) row.allParams[name + ":" + id] = (v && typeof v === "object" && !ArrayBuffer.isView(v) && !Array.isArray(v)) ? Object.prototype.toString.call(v) : plain(v); }catch(e){}
    }
    while(gl.getError() !== 0){}
    row.extensions = gl.getSupportedExtensions();
    row.attributes = gl.getContextAttributes();
    var dbg = gl.getExtension("WEBGL_debug_renderer_info");
    row.unmasked = dbg ? {vendor: gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL), renderer: gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL)} : "[no extension]";
    var aniso = gl.getExtension("EXT_texture_filter_anisotropic");
    row.maxAnisotropy = aniso ? gl.getParameter(aniso.MAX_TEXTURE_MAX_ANISOTROPY_EXT) : "[no extension]";
    row.precision = {};
    [["VERTEX_SHADER", gl.VERTEX_SHADER], ["FRAGMENT_SHADER", gl.FRAGMENT_SHADER]].forEach(function(s){
      ["LOW_FLOAT","MEDIUM_FLOAT","HIGH_FLOAT","LOW_INT","MEDIUM_INT","HIGH_INT"].forEach(function(p){
        var f = gl.getShaderPrecisionFormat(s[1], gl[p]);
        row.precision[s[0] + "." + p] = f ? [f.rangeMin, f.rangeMax, f.precision] : null;
      });
    });
    row.drawingBuffer = [gl.drawingBufferWidth, gl.drawingBufferHeight, gl.drawingBufferColorSpace];
    row.protoOwn = Object.getOwnPropertyNames(Object.getPrototypeOf(gl)).length;
    out[kind] = row;
  });
  return out;
};

probes["webgpu"] = async function(){
  if(!navigator.gpu) return "[absent]";
  var out = {protoOwn: Object.getOwnPropertyNames(Object.getPrototypeOf(navigator.gpu))};
  try{ out.preferredFormat = navigator.gpu.getPreferredCanvasFormat(); }catch(e){ out.preferredFormat = "throw:" + e; }
  try{ out.wgsl = Array.from(navigator.gpu.wgslLanguageFeatures || []); }catch(e){ out.wgsl = "throw:" + e; }
  var adapter = await timeout(navigator.gpu.requestAdapter(), 5000);
  if(!adapter || typeof adapter === "string"){ out.adapter = adapter === null ? null : String(adapter); return out; }
  out.adapterProtoOwn = Object.getOwnPropertyNames(Object.getPrototypeOf(adapter));
  out.features = Array.from(adapter.features);
  out.limits = {}; for(var k in adapter.limits) out.limits[k] = adapter.limits[k];
  out.limitOrder = forIn(adapter.limits);
  out.info = {}; if(adapter.info) for(var k2 in adapter.info) out.info[k2] = plain(adapter.info[k2]);
  return out;
};

probes["canvas"] = async function(){
  // Generic 2D probes. The program's own drawing is replayed in a later step;
  // these fix the text metrics and anti-aliasing behaviour of this device.
  var out = {dpr: devicePixelRatio};
  var c = document.createElement("canvas"); c.width = 240; c.height = 60;
  var x = c.getContext("2d");
  x.textBaseline = "top"; x.font = "14px 'Arial'"; x.fillStyle = "#f60"; x.fillRect(125, 1, 62, 20);
  x.fillStyle = "#069"; x.fillText("Cwm fjordbank glyphs vext quiz, 😃", 2, 15);
  x.fillStyle = "rgba(102, 204, 0, 0.7)"; x.fillText("Cwm fjordbank glyphs vext quiz, 😃", 4, 17);
  out.text = c.toDataURL();
  var widths = {};
  ["monospace","sans-serif","serif","cursive","fantasy","system-ui","Arial","Roboto","Noto Sans","Droid Sans","Helvetica","Times New Roman","Courier New"].forEach(function(f){
    x.font = "18px " + JSON.stringify(f); var m = x.measureText("mmmmmmmmmmlli");
    widths[f] = {width: m.width, ascent: m.actualBoundingBoxAscent, descent: m.actualBoundingBoxDescent,
      fontAscent: m.fontBoundingBoxAscent, fontDescent: m.fontBoundingBoxDescent, left: m.actualBoundingBoxLeft, right: m.actualBoundingBoxRight};
  });
  out.measureText = widths;
  out.metricsProto = Object.getOwnPropertyNames(TextMetrics.prototype);
  var g = document.createElement("canvas"); g.width = 122; g.height = 110;
  var y = g.getContext("2d"); y.globalCompositeOperation = "multiply";
  [["#f2f", 40, 40], ["#2ff", 80, 40], ["#ff2", 60, 80]].forEach(function(r){ y.fillStyle = r[0]; y.beginPath(); y.arc(r[1], r[2], 40, 0, Math.PI * 2, true); y.closePath(); y.fill(); });
  y.fillStyle = "#f9c"; y.arc(60, 60, 60, 0, Math.PI * 2, true); y.arc(60, 60, 20, 0, Math.PI * 2, true); y.fill("evenodd");
  out.geometry = g.toDataURL();
  var e = document.createElement("canvas"); e.width = 16; e.height = 16;
  out.empty = e.toDataURL(); out.emptyJpeg = e.toDataURL("image/jpeg"); out.emptyWebp = e.toDataURL("image/webp").slice(0, 24);
  var span = document.createElement("span"); span.textContent = "mmmmmmmmmmlli"; span.style.cssText = "position:absolute;left:-9999px;font-size:18px;font-family:sans-serif";
  document.body.appendChild(span);
  var r = span.getBoundingClientRect(); out.domText = {width: r.width, height: r.height, offsetW: span.offsetWidth, offsetH: span.offsetHeight};
  out.computedFont = getComputedStyle(document.body).fontFamily + "|" + getComputedStyle(span).fontSize;
  span.remove();
  return out;
};

probes["fonts"] = async function(){
  var out = {families: {}, check: {}};
  var more = ["Roboto","Noto Sans","Noto Serif","Droid Sans","Droid Serif","Droid Sans Mono","Noto Color Emoji","Noto Sans CJK JP","Noto Sans Devanagari",
    "Cutive Mono","Coming Soon","Dancing Script","Carrois Gothic SC","Source Sans Pro","Google Sans","NType 82","Ndot","Arial","Helvetica","Times New Roman",
    "Courier New","Verdana","Georgia","Tahoma","Segoe UI","Calibri","Menlo","Monaco","SF Pro","Ubuntu","DejaVu Sans","Liberation Sans"];
  var all = LISTS.fonts.concat(more.filter(function(f){ return LISTS.fonts.indexOf(f) < 0; }));
  for(var family of all){
    try{ await timeout(new FontFace(family, 'local("' + family + '")').load(), 3000).then(function(v){ out.families[family] = (typeof v === "string") ? v : true; }); }
    catch(e){ out.families[family] = e.name + ": " + e.message; }
    try{ out.check[family] = document.fonts.check('12px "' + family + '"'); }catch(e){ out.check[family] = "throw:" + e; }
  }
  out.documentFonts = {size: document.fonts.size, status: document.fonts.status};
  return out;
};

probes["speech"] = async function(){
  if(!window.speechSynthesis) return "[absent]";
  var voices = speechSynthesis.getVoices();
  if(!voices.length) await timeout(new Promise(function(res){ speechSynthesis.onvoiceschanged = res; }), 3000);
  voices = speechSynthesis.getVoices();
  return {count: voices.length, protoOwn: Object.getOwnPropertyNames(Object.getPrototypeOf(speechSynthesis)),
    voices: voices.map(function(v){ return {name: v.name, lang: v.lang, localService: v.localService, default: v.default, voiceURI: v.voiceURI}; })};
};

probes["audio"] = async function(){
  var out = {};
  var Ctx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
  if(!Ctx) return "[absent]";
  try{
    var ctx = new Ctx(1, 44100, 44100), osc = ctx.createOscillator(), comp = ctx.createDynamicsCompressor();
    osc.type = "triangle"; osc.frequency.value = 10000;
    comp.threshold.value = -50; comp.knee.value = 40; comp.ratio.value = 12; comp.attack.value = 0; comp.release.value = 0.25;
    osc.connect(comp); comp.connect(ctx.destination); osc.start(0);
    var buffer = await timeout(ctx.startRendering(), 8000);
    if(typeof buffer === "string") out.render = buffer; else {
      var data = buffer.getChannelData(0), sum = 0; for(var i = 4500; i < 5000; i++) sum += Math.abs(data[i]);
      out.sum = sum; out.sample = Array.prototype.slice.call(data, 4500, 4532); out.length = data.length;
    }
  }catch(e){ out.render = "throw:" + e; }
  try{
    var live = new (window.AudioContext || window.webkitAudioContext)();
    out.context = values(live, ["sampleRate","baseLatency","outputLatency","state"]);
    out.destination = values(live.destination, ["maxChannelCount","channelCount","channelCountMode","channelInterpretation","numberOfInputs","numberOfOutputs"]);
    var an = live.createAnalyser(); out.analyser = values(an, ["fftSize","frequencyBinCount","minDecibels","maxDecibels","smoothingTimeConstant"]);
    await live.close();
  }catch(e){ out.context = "throw:" + e; }
  return out;
};

probes["webrtc"] = async function(){
  if(!window.RTCPeerConnection) return "[absent]";
  var out = {};
  try{
    var pc = new RTCPeerConnection({iceServers: []}); pc.createDataChannel("x");
    var candidates = [];
    pc.onicecandidate = function(e){ if(e.candidate) candidates.push(e.candidate.candidate); };
    var offer = await pc.createOffer(); await pc.setLocalDescription(offer);
    await new Promise(function(res){ setTimeout(res, 1500); });
    // Addresses are replaced: only the SHAPE of the SDP matters for the profile.
    out.sdp = offer.sdp.replace(/\b\d{1,3}(\.\d{1,3}){3}\b/g, "IP4");
    out.candidates = candidates.map(function(c){ return c.replace(/\b\d{1,3}(\.\d{1,3}){3}\b/g, "IP4").replace(/[0-9a-f]{1,4}(:[0-9a-f]{0,4}){3,7}/gi, "IP6"); });
    pc.close();
  }catch(e){ out.error = String(e); }
  try{ out.audioCaps = RTCRtpSender.getCapabilities("audio"); out.videoCaps = RTCRtpSender.getCapabilities("video"); }catch(e){ out.caps = "throw:" + e; }
  return out;
};

probes["media-capabilities"] = async function(){
  var out = {};
  if(!navigator.mediaCapabilities) return "[absent]";
  for(var codec of ['video/mp4; codecs="avc1.42E01E"','video/mp4; codecs="hev1.1.6.L93.B0"','video/webm; codecs="vp9"','video/mp4; codecs="av01.0.01M.08"','video/webm; codecs="vp8"']){
    try{ out[codec] = plain(await timeout(navigator.mediaCapabilities.decodingInfo({type: "file", video: {contentType: codec, width: 1920, height: 1080, bitrate: 2000000, framerate: 30}}), 3000)); }
    catch(e){ out[codec] = "throw:" + e; }
  }
  return out;
};

async function run(){
  var button = document.getElementById("go"); button.disabled = true;
  log("secure context: " + window.isSecureContext);
  for(var name of Object.keys(probes)){
    var value;
    try{ value = await probes[name](); }catch(e){ value = {probe_error: String(e), stack: String(e && e.stack)}; log("ERR   " + name + " " + e); }
    try{ await post(name, value); }catch(e){ log("POST FAIL " + name + " " + e); }
  }
  log("DONE. Tell Claude.");
  button.disabled = false;
}
document.getElementById("go").onclick = run;
document.getElementById("send").onclick = async function(){
  var f = document.getElementById("file").files[0];
  if(!f){ log("pick a file first"); return; }
  log("uploading " + f.name + " " + f.size + " B ...");
  try{
    var r = await fetch("/upload?name=" + encodeURIComponent(f.name.replace(/[^A-Za-z0-9._-]/g, "_")), {method: "PUT", body: f});
    log(r.ok ? "upload ok" : "upload FAIL " + r.status);
  }catch(e){ log("upload FAIL " + e); }
};
</script></body></html>
`
