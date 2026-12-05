package main

// Declared URL constructor, shared byte for byte between the Node oracle and
// the Go host.
//
// The async half's jailbreak sweep builds "filesystem:///<basename>?#<ms>" and
// calls new URL(...) on it. Chrome's answer, captured:
//
//	new URL("filesystem:///Version.plist?#1792418642271")
//	  -> TypeError: Failed to construct 'URL': Invalid URL
//
// So the throw IS the probe's answer, and the fixture has to throw the same
// TypeError with the same text. It was throwing "Bind must be called on a
// function" instead, because URL was a plain object with createObjectURL on it
// rather than a constructor.
//
// Chrome's URL: own non-enumerable, writable, configurable; length 1; statics
// length, name, prototype, canParse, parse, createObjectURL, revokeObjectURL;
// URL.prototype carries origin, protocol, username, password, host, hostname,
// port, pathname, search, searchParams, hash, href, toJSON, toString,
// constructor.
//
// The Go parser covers what the program uses — absolute http(s) and relative
// against an http(s) base — and throws Chrome's TypeError for everything else.
// It is NOT a WHATWG URL implementation; the Node oracle uses the engine's own
// URL, so any case the program reaches that the Go subset gets wrong shows up
// in the step comparison instead of passing silently.
import (
	"net/url"
	"os"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

const liveURLInvalid = "Failed to construct 'URL': Invalid URL"

// liveBlobURL is the declared, stable blob: string createObjectURL returns.
const liveBlobURL = "blob:fixture/00000000-0000-4000-8000-000000000000"

// liveURLFields parses input (optionally against base) the way the program's
// use needs, or reports that Chrome would reject it.
func liveURLFields(input, base string) (map[string]string, bool) {
	parse := func(s string) (*url.URL, bool) {
		u, err := url.Parse(s)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, false
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return nil, false
		}
		return u, true
	}
	resolved, ok := parse(input)
	if !ok {
		if base == "" {
			return nil, false
		}
		root, rooted := parse(base)
		if !rooted {
			return nil, false
		}
		reference, err := url.Parse(input)
		if err != nil {
			return nil, false
		}
		resolved = root.ResolveReference(reference)
	}
	path := resolved.EscapedPath()
	if path == "" {
		path = "/"
	}
	search := ""
	if resolved.RawQuery != "" {
		search = "?" + resolved.RawQuery
	}
	hash := ""
	if resolved.Fragment != "" {
		hash = "#" + resolved.EscapedFragment()
	}
	origin := resolved.Scheme + "://" + resolved.Host
	return map[string]string{
		"href": origin + path + search + hash, "origin": origin,
		"protocol": resolved.Scheme + ":", "username": resolved.User.Username(),
		"password": "", "host": resolved.Host, "hostname": resolved.Hostname(),
		"port": resolved.Port(), "pathname": path, "search": search, "hash": hash,
	}, true
}

// liveURLOrder is the property order Chrome's URL.prototype exposes, so both
// hosts build the instance the same way.
var liveURLOrder = []string{"origin", "protocol", "username", "password", "host",
	"hostname", "port", "pathname", "search", "hash", "href"}

const bootstrapURLFixtureJS = `(function(){
function rec(api,args){hostEvents.push({api:api,args:args||[]})}
// The engine's own URL is the faithful oracle here; only the two object-URL
// statics are declared, so they record and return a stable string. The second
// realm has no URL of its own, so the page realm's is passed in as hostURL,
// the same way TextEncoder already crosses.
var RealURL=(typeof URL!=="undefined")?URL:hostURL;
Object.defineProperty(RealURL,"createObjectURL",{value:function createObjectURL(o){
 rec("URL.createObjectURL",[wire(o&&typeof o)]);return "BLOB_URL"},
 writable:true,enumerable:false,configurable:true});
Object.defineProperty(RealURL,"revokeObjectURL",{value:function revokeObjectURL(){
 rec("URL.revokeObjectURL",[]);return undefined},
 writable:true,enumerable:false,configurable:true});
function URLWrapper(input,base){
 try{return base===undefined?new RealURL(input):new RealURL(input,base)}
 catch(e){throw new TypeError("INVALID_TEXT")}}
Object.defineProperty(URLWrapper,"name",{value:"URL",configurable:true});
Object.defineProperty(URLWrapper,"length",{value:1,configurable:true});
URLWrapper.prototype=RealURL.prototype;
for (var s of ["canParse","parse","createObjectURL","revokeObjectURL"]) {
 if(typeof RealURL[s]!=="undefined")Object.defineProperty(URLWrapper,s,
  {value:RealURL[s],writable:true,enumerable:false,configurable:true})}
Object.defineProperty(globalThis,"URL",{value:URLWrapper,writable:true,enumerable:false,configurable:true});
})();`

func bootstrapURLFixtureJS2() string {
	return strings.NewReplacer("BLOB_URL", liveBlobURL, "INVALID_TEXT", liveURLInvalid).
		Replace(bootstrapURLFixtureJS)
}

// installBootstrapURLFixture is the Go side.
func installBootstrapURLFixture(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	undef := vm.LivePrimitive(vm.Undefined())
	text := func(v vm.LiveValue) (string, error) {
		if !liveDefinedValue(v) {
			return "", nil
		}
		return r.Coercion.ToString(v)
	}
	ctor, err := r.NativeFunction("URL", 1, true, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		input, base := "", ""
		if len(args) > 0 {
			read, err := text(args[0])
			if err != nil {
				return vm.LiveValue{}, err
			}
			input = read
		}
		if len(args) > 1 && liveDefinedValue(args[1]) {
			read, err := text(args[1])
			if err != nil {
				return vm.LiveValue{}, err
			}
			base = read
		}
		record("URL", []vm.LiveValue{str(input)})
		fields, ok := liveURLFields(input, base)
		if !ok {
			return vm.LiveValue{}, r.Coercion.TypeError(liveURLInvalid)
		}
		instance, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return vm.LiveValue{}, err
		}
		for _, key := range liveURLOrder {
			if err = instance.Set(str(key), str(fields[key])); err != nil {
				return vm.LiveValue{}, err
			}
		}
		for _, name := range []string{"toString", "toJSON"} {
			href := fields["href"]
			f, err := r.NativeFunction(name, 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				return str(href), nil
			})
			if err != nil {
				return vm.LiveValue{}, err
			}
			if err = instance.Set(str(name), vm.LiveValue{Object: f}); err != nil {
				return vm.LiveValue{}, err
			}
		}
		return vm.LiveValue{Object: instance}, nil
	})
	if err != nil {
		return err
	}
	for _, entry := range []struct {
		name   string
		length float64
		body   func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)
	}{
		{"createObjectURL", 1, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
			kind := "undefined"
			if len(args) > 0 {
				kind = liveTypeOf(args[0])
			}
			record("URL.createObjectURL", []vm.LiveValue{str(kind)})
			return str(liveBlobURL), nil
		}},
		{"revokeObjectURL", 1, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("URL.revokeObjectURL", nil)
			return undef, nil
		}},
		{"canParse", 1, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
			input, base := "", ""
			if len(args) > 0 {
				read, err := text(args[0])
				if err != nil {
					return vm.LiveValue{}, err
				}
				input = read
			}
			if len(args) > 1 && liveDefinedValue(args[1]) {
				read, err := text(args[1])
				if err != nil {
					return vm.LiveValue{}, err
				}
				base = read
			}
			_, ok := liveURLFields(input, base)
			return vm.LivePrimitive(vm.Bool(ok)), nil
		}},
	} {
		f, err := r.NativeFunction(entry.name, entry.length, false, entry.body)
		if err != nil {
			return err
		}
		if _, err = ctor.DefineOwnProperty(str(entry.name), vm.LiveProperty{
			Value: vm.LiveValue{Object: f}, Writable: true, Configurable: true}); err != nil {
			return err
		}
	}
	// Chrome keeps URL own, writable, configurable and NON-enumerable.
	_, err = r.Global.DefineOwnProperty(str("URL"), vm.LiveProperty{
		Value: vm.LiveValue{Object: ctor}, Writable: true, Configurable: true})
	return err
}

// The /fp page's own shape, read from the live HTML (fetched same-origin from
// the /fp document, evidence/2026-10-20/live-tl/fp-page.json):
//
//	<script>
//	window.KPSDK={};
//	KPSDK.now = performance.now ? performance.now.bind(performance) : Date.now.bind(Date);
//	KPSDK.start = KPSDK.now();
//	window.parent.postMessage('KPSDK:MC:<im>:D1gEBXBUXVxYQg:F142AkFRRE1F:ClkRBEFKW15XQgxZXA:BlkGE0pIQHhYUjZTXAY','*');
//	</script>
//	<script src="/<client>/<site>/ips.js?KP_UIDz=<203 chars>&x-kpsdk-v=j-1.2.904&x-kpsdk-im=<91 chars>"></script>
//
// Two things the fixture had wrong:
//
//  1. the KPSDK field is `start`, not `scriptStart`;
//  2. ips.js reads x-kpsdk-im OUT OF ITS OWN SCRIPT URL, and the fixture's
//     script src carried no query string at all — so the program had no way to
//     obtain the im token the /tl request needs.
//
// The token VALUES below are declared placeholders of the captured shapes
// (KP_UIDz 203 characters, x-kpsdk-im 91 characters starting "AA"); the live
// ones are session-scoped and are not replayed.
// liveFPOriginEnv overrides the fixture origin with a captured real one.
//
// The investigation reached a positive finding that relocates the defect: as
// our run executes the 904 program, NO code path calls the envelope promise's
// resolve (remaining.md §7w.9) — every closure in that scope was invoked, no
// branch skips a call, no host operation went unanswered. The reading that
// survives is that a declared INPUT steers the program onto a different
// continuation far earlier (§7w.10), and the most obviously synthetic input is
// the origin: `https://fixture.invalid` is not a real origin, the program reads
// `location.origin` twelve times, and the captured real document is served from
// `https://k.twitchcdn.net`.
//
// An environment override rather than a constant, for the same reason
// LIVE_FP_INLINE_TEXT is one: the real values belong to a captured session and
// CLAUDE.md keeps session material in private evidence.
const liveFPOriginEnv = "LIVE_FP_ORIGIN"

// liveFPDefaultOrigin is the synthetic origin used when nothing is supplied.
const liveFPDefaultOrigin = "https://fixture.invalid"

// liveFPOrigin is the origin every /fp-page value is built from.
func liveFPOrigin() string {
	if liveFPSession != nil {
		if u, err := url.Parse(liveFPSession.PageURL); err == nil {
			return u.Scheme + "://" + u.Host
		}
	}
	if override := strings.TrimSpace(os.Getenv(liveFPOriginEnv)); override != "" {
		return strings.TrimSuffix(override, "/")
	}
	return liveFPDefaultOrigin
}

const liveFPScriptPathSuffix = "/149e9513-01fa-4fb0-aad4-566afd725d1b/" +
	"2d206a39-8ed7-437e-a3be-862e0f06eea3/ips.js"

// liveFPScriptPath is the absolute script URL, origin included.
func liveFPScriptPath() string {
	if liveFPSession != nil {
		u, _ := url.Parse(liveFPSession.ScriptURL)
		u.RawQuery, u.Fragment = "", ""
		return u.String()
	}
	return liveFPOrigin() + liveFPScriptPathSuffix
}

// Structurally realistic placeholders, not the live tokens. The SDK parses
// KP_UIDz out of its own script URL and sends it as the /tl request's
// x-kpsdk-ct, so a run of zeros is not a safe stand-in: these are base62 /
// base64url strings of the captured lengths, generated deterministically.
const liveFPKPUIDz = "0DkGQODRaDerdLOTt6xhbRnME1yrhHlPpwYDQuxhKMuP2ZAznXkBz40QCifBEV0" +
	"TBNBmFHITBKCcLJSo4sXn8259eur6EAMowJjrYzvhGRDJZerVqXp8adDfydgn2sBTaFRykvx1CWl7B0" +
	"4AmTqa739zbadvKzAhM71P6krLmTLxCil46Rm8ElNSMyLjrsPFa3n76AdtWfh"

const liveFPIM = "AAZJ2qd4cI1XkJY_esB8MrIqdpcYwMmdaPSbaE8kghmx09zcbYpzsWnnEcf-BAvG" +
	"fNnliVtocE3VRbeB4NF2Djbs2Vf"

// liveFPScriptSrc is the script src the fixture reports, with the query the
// live /fp page supplies.
func liveFPScriptSrc() string {
	if liveFPSession != nil {
		return liveFPSession.ScriptURL
	}
	return liveFPScriptPath() + "?KP_UIDz=" + liveFPKPUIDz +
		"&x-kpsdk-v=j-1.2.904&x-kpsdk-im=" + liveFPIM
}

// liveFPCookie is document.cookie on the live /fp page: MEASURED EMPTY.
// The server sets KP_UIDz-ssn and KP_UIDz, but BOTH carry HttpOnly, so script
// sees neither; reading document.cookie on the live k.twitchcdn.net origin
// returns "". The session x-kpsdk-ct therefore does NOT reach ips.js through
// the cookie jar, and a fixture that invents one there would be lying.
func liveFPCookie() string { return "" }

// liveFPPageURL is the /fp document's own URL, used for document.baseURI,
// document.URL and document.documentURI. The program runs
// new URL(scriptSrc, document.baseURI) and then tests the result, so an
// undefined baseURI made that read throw.
// liveFPPageURL is the /fp document's own URL.
func liveFPPageURL() string {
	if liveFPSession != nil {
		return liveFPSession.PageURL
	}
	return liveFPOrigin() + "/fp"
}

// liveFPMCToken is the KPSDK:MC handshake token the /fp page posts to its
// parent, as a declared placeholder of the MEASURED shape: five colon-joined
// segments of 91, 14, 12, 18 and 19 characters, the first of which is the same
// value as x-kpsdk-im. The live token is session-scoped and is never replayed
// or committed, exactly as liveFPKPUIDz and liveFPIM are not.
func liveFPMCToken() string {
	if liveFPSession != nil {
		return liveFPSession.MCToken
	}
	return liveFPIM + ":D1gEBXBUXVxYQg:F142AkFRRE1F:ClkRBEFKW15XQgxZXA:BlkGE0pIQHhYUjZTXAY"
}

// liveFPInlineScriptText is the text of the /fp page's FIRST script element,
// the inline KPSDK bootstrap. MEASURED in Chrome on the live document as 356
// characters; the placeholder MC token keeps this build's exact shape without
// committing a session value, so the length matches to within the token's own
// (identical) length.
// liveFPInlineScriptEnv names a FILE holding the REAL inline script text of a
// live /fp document.
//
// It is an environment variable and not a source constant for a reason that is
// a project rule, not a preference: that text embeds the session's
// `x-kpsdk-im` inside its `KPSDK:MC:` token, and CLAUDE.md requires header
// values to stay in private evidence. So the real text is supplied at run time
// from a capture (evidence/<date>/live-tl/fp-inline-script.txt, extracted from
// fp-page.json) and the committed value stays a placeholder of the same
// measured length, 356 characters.
const liveFPInlineScriptEnv = "LIVE_FP_INLINE_TEXT"

// liveFPInlineScriptCaptured returns the captured inline script text and
// whether a capture was supplied. A missing or unreadable file is "not
// supplied", never a silent empty string, because an empty inline script is
// itself a measurable value and must not be invented.
func liveFPInlineScriptCaptured() (string, bool) {
	if liveFPSession != nil {
		return liveFPSession.InlineScript, true
	}
	path := strings.TrimSpace(os.Getenv(liveFPInlineScriptEnv))
	if path == "" {
		return "", false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	text := strings.TrimRight(string(raw), "\r\n")
	if text == "" {
		return "", false
	}
	return text, true
}

func liveFPInlineScriptText() string {
	if captured, ok := liveFPInlineScriptCaptured(); ok {
		return captured
	}
	return "window.KPSDK={};KPSDK.now=typeof performance!=='undefined'&&performance.now?" +
		"performance.now.bind(performance):Date.now.bind(Date);" +
		"KPSDK.start=KPSDK.now();window.parent.postMessage('KPSDK:MC:" +
		liveFPMCToken() + "', '*');"
}

// liveFPDocumentInnerHTML is document.documentElement.innerHTML on the /fp
// page.
//
// This existed as a gap with a direct consequence. The SDK's own
// anti-automation telemetry (decode it with -mode live-detector-telemetry)
// reported check `loc` as `e=1`, "TypeError: Cannot read properties of
// undefined (reading 'substr')". The throw report named the member chain: the
// check tests location.host for "localhost" and "127.0.0.1", location.protocol
// for "file:", "about:" and "data:", reads location.port, and then takes a
// prefix of document.documentElement.innerHTML. Only `div` elements carried an
// innerHTML accessor, so `documentElement.innerHTML` was undefined and the
// check threw instead of answering.
//
// The markup is the MEASURED structure of the live /fp document
// (evidence/2026-10-20/refetch-917b/fp.html), with every session-scoped token
// replaced by the declared placeholders above. Note `&amp;`: the live page
// HTML-escapes the ampersands in the script src, and innerHTML reports the
// serialized attribute, not the decoded URL.
//
// LIMITATION: innerHTML in a browser is a LIVE serialization of the DOM, and
// the SDK appends iframes, a canvas and an input to the body before this check
// runs. This fixture returns the document as served and does NOT reflect those
// mutations, so a prefix longer than the head plus the two original scripts is
// not faithful. The check reads a prefix, so this is testable rather than
// assumed, but it is an open limitation and not a verified match.
func liveFPDocumentInnerHTML() string {
	if liveFPSession != nil {
		return liveFPSession.InnerHTML
	}
	return "<head></head><body><script>window.KPSDK={};" +
		"KPSDK.now=typeof performance!=='undefined'&&performance.now?" +
		"performance.now.bind(performance):Date.now.bind(Date);" +
		"KPSDK.start=KPSDK.now();window.parent.postMessage('KPSDK:MC:" +
		liveFPMCToken() + "', '*');</script><script src=\"" +
		strings.ReplaceAll(liveFPScriptSrcPath(), "&", "&amp;") +
		"\"></script></body>"
}

// liveFPScriptSrcPath is the script src as the /fp page writes it: a
// ROOT-RELATIVE path, not an absolute URL. The served page uses
// `src="/<uuid>/<uuid>/ips.js?..."`, which is why the program resolves it
// against document.baseURI.
func liveFPScriptSrcPath() string {
	absolute := liveFPScriptSrc()
	if trimmed, found := strings.CutPrefix(absolute, liveFPOrigin()); found {
		return trimmed
	}
	return absolute
}

// init rewrites the declared location values from liveFPOrigin(), so an origin
// supplied through LIVE_FP_ORIGIN reaches `location` as well as the script URL
// and baseURI.
//
// An init rather than a literal because bootstrapBrowserFixture is a
// package-level map built at load time and the override is an environment
// value; an init is the earliest point at which both exist.
func init() {
	origin := liveFPOrigin()
	host := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	location, ok := bootstrapBrowserFixture["location"]
	if !ok {
		return
	}
	location["origin"] = origin
	location["href"] = origin + "/fp"
	location["host"] = host
	location["hostname"] = host
}
