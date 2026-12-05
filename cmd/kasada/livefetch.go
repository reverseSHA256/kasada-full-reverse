package main

// fetch.
//
// `fetch` existed only as an existence-only STUB in the declared global
// inventory (`live904globalsdata.go`, Kind "function"), so calling it answered
// nothing. That mattered, and REA found it: a browser-scenario capture of the
// real /fp page in real Chrome 155 records SIX requests —
//
//	GET  /fp?x-kpsdk-v=j-1.2.904
//	GET  /ips.js?KP_UIDz=…
//	GET  blob:https://k.twitchcdn.net/<uuid>
//	GET  https://cloudflare.com/cdn-cgi/trace
//	GET  blob:https://k.twitchcdn.net/<uuid>
//	POST /tl
//
// and NO request to reporting.cdndex.io. Our run made exactly one request, the
// reporting.cdndex.io error report, which is the cleanest confirmation
// available that that report is a failure signal and not routine telemetry.
//
// Two of those six are `fetch` calls our realm could not make: the Cloudflare
// trace and the two blob URLs. `https://cloudflare.com/cdn-cgi/trace` is in
// the 904 string table verbatim, adjacent to `gpb` and `overflow-inline` —
// and the CSS/overflow collector is one of the promises that never settles.
//
// DESIGN RULE: an unrecognised URL REJECTS, it never hangs. A browser's fetch
// always settles; a fixture that returns a permanently pending promise invents
// a state no browser produces and hides itself as a mystery hang. Unrecognised
// URLs are also recorded so they surface as a named gap.
import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveCloudflareTraceURL is the endpoint, read verbatim from the 904 string
// table.
const liveCloudflareTraceURL = "https://cloudflare.com/cdn-cgi/trace"

// liveCloudflareTraceBody builds the trace response.
//
// MEASURED in real Chrome 155 from the live /fp origin: status 200, type
// "cors", content-type "text/plain", 16 lines, 345 characters, trailing
// newline, keys in this order:
//
//	fl h ip ts visit_scheme uag colo sliver http loc tls sni warp gateway rbi kex
//
// with value lengths 7, 14, 35, 14, 5, 117, 3, 9, 6, 2, 7, 9, 3, 3, 3, 14.
//
// The VALUES are deliberately placeholders of the measured lengths, exactly as
// liveFPKPUIDz and liveFPIM are: the real body carries this machine's public IP
// address (`ip`, 35 characters, an IPv6 literal), its Cloudflare colo and its
// timestamp. Those are not committed. Two values ARE real because they are not
// secret and are checkable: `h` is the host, and `uag` is the user agent, which
// the endpoint echoes — 117 characters, which is exactly len(liveChromeUA), and
// that agreement is why the UA had to be unified first (§2.8).
func liveCloudflareTraceBody() string {
	if liveFPSession != nil {
		return liveFPSession.TraceBody
	}
	lines := []struct {
		key, value string
	}{
		{"fl", "0f000aa"},
		{"h", "cloudflare.com"},
		{"ip", "0000:0000:0000:0000:0000:0000:0000:0"},
		{"ts", "1792481700.000"},
		{"visit_scheme", "https"},
		{"uag", liveUA()},
		{"colo", "AAA"},
		{"sliver", "none-0000"},
		{"http", "http/3"},
		{"loc", "XX"},
		{"tls", "TLSv1.3"},
		{"sni", "plaintext"},
		{"warp", "off"},
		{"gateway", "off"},
		{"rbi", "off"},
		{"kex", "X25519MLKEM768"},
	}
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(line.key)
		b.WriteString("=")
		b.WriteString(line.value)
		b.WriteString("\n")
	}
	return b.String()
}

// liveFetchJS is the JS twin of installLiveFetch, for the Node oracle.
//
// MEASURED need, not symmetry for its own sake: the oracle's fetch was a stub
// that THREW ("declared fetch host boundary", trace904.go), and the async
// differential found the consequence on its first run — the two hosts are
// identical for 35,711 steps and diverge at 35,712, where the oracle's throw
// sends the program down an error path while our Go realm answers the
// Cloudflare trace for real. Every comparison past that point was our normal
// path against the original's error path (remaining.md §8.1).
//
// The body is rendered from liveCloudflareTraceBody() and the Response shape
// from the same field list the Go path uses, so the two cannot drift. An
// unrecognised URL REJECTS, matching the Go design rule.
func liveFetchJS() string {
	body, err := json.Marshal(liveCloudflareTraceBody())
	if err != nil {
		body = []byte(`""`)
	}
	url, err := json.Marshal(liveCloudflareTraceURL)
	if err != nil {
		url = []byte(`""`)
	}
	return `(function(){var TRACE_URL=` + string(url) + `,TRACE_BODY=` + string(body) + `;
function mk(u,b,ct,st){var h={get:function(n){return String(n).toLowerCase()==="content-type"?ct:null}};
 return {ok:st>=200&&st<300,status:st,statusText:st===200?"OK":"",type:"cors",url:u,redirected:false,
  bodyUsed:false,headers:h,
  text:function(){return Promise.resolve(b)},
  arrayBuffer:function(){var a=new ArrayBuffer(b.length),v=new Uint8Array(a);
   for(var i=0;i<b.length;i++)v[i]=b.charCodeAt(i)&255;return Promise.resolve(a)}}}
var f=function fetch(u){var s=typeof u==="string"?u:(u&&u.url)||"";
 hostEvents.push({api:"fetch",args:[wire(s)]});
 if(s===TRACE_URL)return Promise.resolve(mk(s,TRACE_BODY,"text/plain",200));
 if(s.indexOf("blob:")===0){var bb=(globalThis.__blobBodies||{})[s];
  if(typeof bb==="string")return Promise.resolve(mk(s,bb,"text/javascript",200));}
 return Promise.reject(new TypeError("Failed to fetch"))};
Object.defineProperty(f,"name",{value:"fetch",configurable:true});
Object.defineProperty(globalThis,"fetch",{value:f,writable:true,enumerable:true,configurable:true})})();`
}

// liveBlobCounter mints a distinct blob url per createObjectURL call. Real
// Chrome returns a fresh UUID each time; one constant url for every blob is
// observable, and REA's capture shows the program fetching two of them.
var liveBlobCounter int

// liveBlobBodies maps a blob: URL to the text it was created from, so a fetch
// of a blob URL returns what the program put in it. Registered by
// URL.createObjectURL.
var liveBlobBodies = map[string]string{}

// liveFetchUnrecognised records URLs the fixture could not answer, so a gap is
// reported rather than inferred from a hang.
var liveFetchUnrecognised []string

// liveFetchFailure is the rejection a browser produces for a failed fetch:
// a REJECTED promise carrying a TypeError, never a pending one.
func liveFetchFailure(r *vm.LiveCoreRealm) (vm.LiveValue, error) {
	thrown := r.Coercion.TypeError("Failed to fetch")
	var carried *vm.LiveThrown
	if !errors.As(thrown, &carried) {
		return vm.LiveValue{}, thrown
	}
	return r.RejectedPromise(carried.Value)
}

// installLiveFetch installs the global fetch.
func installLiveFetch(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	num := func(n float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(n)) }
	undef := vm.LivePrimitive(vm.Undefined())
	object := func() (vm.LiveObject, error) {
		return vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	}
	// response builds a Response with the members the program reads.
	response := func(url, body, contentType string, status float64) (vm.LiveValue, error) {
		headers, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		get, err := r.NativeFunction("get", 1, false, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			name := ""
			if len(a) > 0 && a[0].Object == nil && a[0].Primitive.Kind == vm.KindString {
				name = strings.ToLower(a[0].Primitive.Str)
			}
			if name == "content-type" {
				return str(contentType), nil
			}
			// A header a browser does not send reads as null, not undefined.
			return vm.LivePrimitive(vm.Null()), nil
		})
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = headers.Set(str("get"), vm.LiveValue{Object: get}); err != nil {
			return vm.LiveValue{}, err
		}
		resp, err := object()
		if err != nil {
			return vm.LiveValue{}, err
		}
		statusText := "OK"
		if status != 200 {
			statusText = ""
		}
		for _, field := range []struct {
			name  string
			value vm.LiveValue
		}{
			{"ok", vm.LivePrimitive(vm.Bool(status >= 200 && status < 300))},
			{"status", num(status)},
			{"statusText", str(statusText)},
			{"type", str("cors")},
			{"url", str(url)},
			{"redirected", vm.LivePrimitive(vm.Bool(false))},
			{"bodyUsed", vm.LivePrimitive(vm.Bool(false))},
			{"headers", vm.LiveValue{Object: headers}},
		} {
			if err = resp.Set(str(field.name), field.value); err != nil {
				return vm.LiveValue{}, err
			}
		}
		text, err := r.NativeFunction("text", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("fetch.text", []vm.LiveValue{num(float64(len(body)))})
			return r.FulfilledPromise(str(body))
		})
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = resp.Set(str("text"), vm.LiveValue{Object: text}); err != nil {
			return vm.LiveValue{}, err
		}
		buffer, err := r.NativeFunction("arrayBuffer", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			record("fetch.arrayBuffer", []vm.LiveValue{num(float64(len(body)))})
			bytes, err := r.NewArrayBufferBytes([]byte(body))
			if err != nil {
				return vm.LiveValue{}, err
			}
			return r.FulfilledPromise(bytes)
		})
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = resp.Set(str("arrayBuffer"), vm.LiveValue{Object: buffer}); err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: resp}, nil
	}
	fetch, err := r.NativeFunction("fetch", 1, false, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		url := ""
		if len(args) > 0 && args[0].Object == nil && args[0].Primitive.Kind == vm.KindString {
			url = args[0].Primitive.Str
		}
		record("fetch", []vm.LiveValue{str(url)})
		switch {
		case url == liveCloudflareTraceURL:
			body := liveCloudflareTraceBody()
			value, err := response(url, body, "text/plain", 200)
			if err != nil {
				return vm.LiveValue{}, err
			}
			return r.FulfilledPromise(value)
		case strings.HasPrefix(url, "blob:"):
			body, known := liveBlobBodies[url]
			if !known {
				// An unregistered blob URL is a real browser error, and it
				// settles: a browser rejects with a TypeError.
				liveFetchUnrecognised = append(liveFetchUnrecognised, url)
				return liveFetchFailure(r)
			}
			value, err := response(url, body, "text/javascript", 200)
			if err != nil {
				return vm.LiveValue{}, err
			}
			return r.FulfilledPromise(value)
		}
		// Anything else REJECTS rather than hanging; see the design rule above.
		liveFetchUnrecognised = append(liveFetchUnrecognised, url)
		return liveFetchFailure(r)
	})
	if err != nil {
		return err
	}
	if _, err = r.Global.DefineOwnProperty(str("fetch"), vm.LiveProperty{
		Value: vm.LiveValue{Object: fetch}, Writable: true,
		Enumerable: true, Configurable: true}); err != nil {
		return err
	}
	_ = undef
	return nil
}

// liveFetchReport says what fetch answered and what it could not, so a run
// states its own network surface.
func liveFetchReport() map[string]any {
	return map[string]any{
		"unrecognised_urls":     liveFetchUnrecognised,
		"registered_blob_urls":  len(liveBlobBodies),
		"cloudflare_trace_url":  liveCloudflareTraceURL,
		"cloudflare_body_bytes": len(liveCloudflareTraceBody()),
		"limitation": fmt.Sprintf("Only %q and registered blob: URLs are answered. Every "+
			"other URL REJECTS with a TypeError, as a browser does for a failed fetch, and is "+
			"listed here. Nothing returns a permanently pending promise. The trace body's "+
			"values are placeholders of the MEASURED lengths; the real body carries this "+
			"machine's public IP, colo and timestamp and is not committed.",
			liveCloudflareTraceURL),
	}
}
