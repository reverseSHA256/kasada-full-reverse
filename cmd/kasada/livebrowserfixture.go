package main

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// Declared synthetic browser fixture for the parent profile. One table drives
// both the original Node oracle (rendered to JS) and the Go host, so the two
// sides see identical values. Each property is an enumerable configurable
// getter that records "<object>.<property>" host events. These are not real
// browser objects, prototypes or descriptors; the values are synthetic inputs,
// not a fingerprint of any real device.
var bootstrapBrowserFixture = map[string]map[string]any{
	"navigator": {
		"userAgent": liveChromeUA,
		"language":  liveChromeLanguage,
		"platform":  "MacIntel",
		// MEASURED: 15 on this machine. It was 8, which went with the old "Apple
		// M1" GPU string and against everything else measured here.
		"hardwareConcurrency": 15.0,
	},
	"screen": {
		// RE-MEASURED 2026-10-21 in real headed Chrome 155 on the live origin
		// (evidence/2026-10-21/chrome-fp429/geometry.json). The previous values
		// — 2560x1440, avail 2560x1318, 30-bit colour — were also genuinely
		// measured, on an HDR display that is no longer attached. THE DISPLAY
		// CONFIGURATION CHANGED, so this is a re-measurement and not a
		// correction of an error.
		//
		// Why it matters beyond fidelity: the real browser /tl body used as the
		// row-diff reference was captured on THIS display, so a fixture
		// describing the old one disagrees with the reference on every screen
		// and window row. A boundary trace of the real browser
		// (evidence/2026-10-21/boundary/) attributed missing rows to exactly
		// these properties.
		//
		// Two of the old values were wrong on ANY display: availTop 0 is
		// impossible on macOS, where the menu bar always occupies the top of
		// the screen (measured 30), and colorDepth/pixelDepth must agree with
		// what the attached display reports.
		// 2026-10-25 re-measure: the decrypted real Chrome /tl body
		// (evidence/2026-10-25/chrome-decrypt) carries 2560x1440 with
		// availHeight 1318 on this Mac; rows were matched to properties by the
		// fixture's own unique old values (1080, 958) at the same positions.
		"height": 1440.0, "width": 2560.0, "availHeight": 1318.0, "availWidth": 2560.0,
		"colorDepth": 30.0, "pixelDepth": 30.0, "availLeft": 0.0, "availTop": 30.0,
		// MEASURED false: one display attached.
		"isExtended": false,
		// screen.orientation lives here so it is an accessor on Screen.prototype,
		// which is where Chrome keeps it; sos reads its type.
		"orientation": domObj{{"type", chromeOrientationType}, {"angle", float64(chromeOrientationAngle)}, {"onchange", nil}},
	},
	"location": {
		// Chrome's own-property list on location, MEASURED on the live /fp page,
		// is valueOf, ancestorOrigins, href, origin, protocol, host, hostname,
		// port, pathname, search, hash, assign, reload, replace, toString. The
		// `port` entry was missing here and the SDK's `loc` check reads it; on a
		// default https page Chrome reports it as the empty string, not the port
		// number. The function members (assign/reload/replace/toString/valueOf)
		// and ancestorOrigins are still absent — no decoded check has been
		// observed reading them, so they are recorded as a known gap rather than
		// invented.
		"origin": "https://fixture.invalid", "href": "https://fixture.invalid/fp", "protocol": "https:", "host": "fixture.invalid", "hostname": "fixture.invalid", "port": "", "pathname": "/fp", "search": "", "hash": "",
	},
}

func browserFixtureKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func bootstrapBrowserFixtureJS() string {
	var b strings.Builder
	for _, name := range browserFixtureKeys(map[string]any{"location": 0}) {
		fmt.Fprintf(&b, "var fixture_%s={};", name)
		props := bootstrapBrowserFixture[name]
		for _, k := range browserFixtureKeys(props) {
			v, _ := json.Marshal(props[k])
			fmt.Fprintf(&b, `Object.defineProperty(fixture_%s,%q,{enumerable:true,configurable:true,get:function(){hostEvents.push({api:%q,args:[]});return %s}});`, name, k, name+"."+k, v)
		}
		fmt.Fprintf(&b, `Object.defineProperty(globalThis,%q,{value:fixture_%s,writable:true,enumerable:true,configurable:true});`, name, name)
	}
	return b.String()
}

func installBootstrapBrowserFixture(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	for _, name := range browserFixtureKeys(map[string]any{"location": 0}) {
		o, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return err
		}
		props := bootstrapBrowserFixture[name]
		for _, k := range browserFixtureKeys(props) {
			api, raw := name+"."+k, props[k]
			var value vm.LiveValue
			switch v := raw.(type) {
			case string:
				value = str(v)
			case float64:
				value = vm.LivePrimitive(vm.Number(v))
			default:
				return fmt.Errorf("unsupported fixture value for %s", api)
			}
			getter, err := r.NativeFunction("get", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
				record(api, nil)
				return value, nil
			})
			if err != nil {
				return err
			}
			if _, err = o.DefineOwnProperty(str(k), vm.LiveProperty{Accessor: true, Getter: vm.LiveValue{Object: getter}, Setter: vm.LivePrimitive(vm.Undefined()), Enumerable: true, Configurable: true}); err != nil {
				return err
			}
		}
		if _, err = r.Global.DefineOwnProperty(str(name), vm.LiveProperty{Value: vm.LiveValue{Object: o}, Writable: true, Enumerable: true, Configurable: true}); err != nil {
			return err
		}
	}
	return nil
}

// Declared timer fixture: setTimeout/setInterval record the delay and return
// ids 1, 2, ... (browser-like integers); callbacks never run because the oracle
// reports before any task. clearTimeout/clearInterval record the id.
const bootstrapTimerFixtureJS = `var hostSetImmediate=setImmediate;var hostTimer=0,hostTimers=[],hostNow=0;function timerDelay(d){var n=Number(d);if(n!==n||n<0)n=0;return Math.floor(n)}["setTimeout","setInterval"].forEach(function(n){var fn=function(f,d){hostEvents.push({api:n,args:[wire(typeof f),wire(d)]});hostTimer+=1;var delay=timerDelay(d);hostTimers.push({id:hostTimer,fn:f,args:Array.prototype.slice.call(arguments,2),delay:delay,at:hostNow+delay,interval:n==="setInterval"});return hostTimer};Object.defineProperty(fn,"name",{value:n,configurable:true});Object.defineProperty(globalThis,n,{value:fn,writable:true,enumerable:true,configurable:true})});["clearTimeout","clearInterval"].forEach(function(n){var fn=function(id){hostEvents.push({api:n,args:[wire(id)]});for(var i=0;i<hostTimers.length;i++)if(hostTimers[i].id===Number(id)){hostTimers.splice(i,1);break}};Object.defineProperty(fn,"name",{value:n,configurable:true});Object.defineProperty(globalThis,n,{value:fn,writable:true,enumerable:true,configurable:true})});
function settleJobs(){return new Promise(function(d){hostSetImmediate(d)}).then(function(){hostEvents.push({api:"timer.turn",args:[wire(1)]});return new Promise(function(d){hostSetImmediate(d)})}).then(function(){hostEvents.push({api:"timer.turn",args:[wire(2)]})})}
async function driveTimers(limit){for(var fired=0;fired<limit;fired++){await settleJobs();var next=null;for(var i=0;i<hostTimers.length;i++){var t=hostTimers[i];if(next===null||t.at<next.at||(t.at===next.at&&t.id<next.id))next=t}if(next===null)return fired;hostTimers.splice(hostTimers.indexOf(next),1);hostNow=next.at;hostEvents.push({api:"timer.fire",args:[wire(next.id),wire(next.at),wire(hostStepCount?hostStepCount():-1)]});if(typeof next.fn==="function"){try{next.fn.apply(undefined,next.args)}catch(e){hostEvents.push({api:"timer.error",args:[wire(errorWire(e))]})}}else hostEvents.push({api:"timer.skip",args:[wire(typeof next.fn)]});if(next.interval){next.at=hostNow+Math.max(next.delay,4);hostTimers.push(next)}await settleJobs();hostEvents.push({api:"timer.settled",args:[wire(next.id),wire(hostStepCount?hostStepCount():-1)]})}return limit}`

// bootstrapTimerQueue is the Go side of the declared virtual-time timer loop.
// Timers fire in (at, id) order; the clock jumps to each timer's due time and
// every promise job is drained after each callback, matching driveTimers in
// the Node oracle. Date.now/performance.now are separate declared clocks.
type bootstrapTimerQueue struct {
	entries []*bootstrapTimerEntry
	now     float64
	next    float64
	// nextID is the timer id counter. It lives on the QUEUE, not on the
	// install, so two realms sharing one queue share one id space. Without
	// that, the second realm restarted at 1 and a clearTimeout in either realm
	// could cancel the other's timer with the same id — and the Node oracle,
	// whose second realm forwards to the page's own functions, would have used
	// one counter while Go used two.
	nextID float64
	// Stop, when set, is asked after every finished turn; true ends the run.
	Stop func() bool
	// realmIDs: Chrome numbers timers per WINDOW — a fresh iframe's first
	// setTimeout returns 1. Two decrypted real bodies (rows 334/359: Chrome
	// 1/2, ours 58/59 from the shared counter) show it. Entries carry their
	// realm so clearTimeout in one window never cancels the other's timer.
	realmIDs map[*vm.LiveCoreRealm]float64
	// Steps reports the kernel step count, so each timer turn is marked with
	// the same step index the Node oracle records from its own step log. That
	// pins the two host-event streams to the step trace they came from.
	Steps func() int
}

// liveHostTimeouts holds each realm's host-internal scheduler (no window id).
var liveHostTimeouts = map[*vm.LiveCoreRealm]vm.LiveValue{}

// liveHostSetTimeout returns the realm's internal scheduler, falling back to
// the window's setTimeout when timers are not installed.
func liveHostSetTimeout(r *vm.LiveCoreRealm) (vm.LiveValue, error) {
	if f, ok := liveHostTimeouts[r]; ok {
		return f, nil
	}
	return r.Global.Get(vm.LivePrimitive(vm.String("setTimeout")))
}

type bootstrapTimerEntry struct {
	realm    *vm.LiveCoreRealm
	id       float64
	fn       vm.LiveValue
	args     []vm.LiveValue
	delay    float64
	at       float64
	interval bool
}

// Run fires up to limit timers, draining microtasks before and after each.
//
// Draining BEFORE is not cosmetic: a task runs only once the microtask queue is
// empty. This loop used to drain only after a callback, so on entry — the
// moment the synchronous phase ends with promise jobs still queued — the first
// timer fired ahead of them. Every fingerprint collector is
// Promise.race([collect(), setTimeout(() => resolve("timeout"), 800)]), so a
// collector resolving through microtasks at virtual time 0 was losing to an
// 800ms timer. Both hosts had the identical fault, which is why the
// differential stayed green while both were wrong about a real browser.
func (q *bootstrapTimerQueue) Run(r *vm.LiveCoreRealm, limit int, record func(string, []vm.LiveValue), errorWire func(error) string) (int, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	num := func(n float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(n)) }
	for fired := 0; fired < limit; fired++ {
		// Microtasks first, and before the next timer is even selected, because
		// a microtask can schedule a timer that is due sooner.
		if err := r.DrainMicrotasks(200000); err != nil {
			return fired, err
		}
		var next *bootstrapTimerEntry
		index := -1
		for i, t := range q.entries {
			if next == nil || t.at < next.at || (t.at == next.at && t.id < next.id) {
				next, index = t, i
			}
		}
		if next == nil {
			return fired, nil
		}
		q.entries = append(q.entries[:index], q.entries[index+1:]...)
		q.now = next.at
		record("timer.fire", []vm.LiveValue{num(next.id), num(next.at), num(float64(q.stepCount()))})
		if callable, ok := next.fn.Object.(vm.LiveCallable); ok {
			if _, err := callable.Call(vm.LivePrimitive(vm.Undefined()), next.args); err != nil {
				var thrown *vm.LiveThrown
				if !errors.As(err, &thrown) {
					return fired, err
				}
				record("timer.error", []vm.LiveValue{str(errorWire(err))})
			}
		} else {
			record("timer.skip", []vm.LiveValue{str(liveTypeOf(next.fn))})
		}
		if next.interval {
			// HTML clamps a nested timer to 4ms. Without it a setInterval(fn, 0)
			// re-queues at the same virtual time and starves every later timer,
			// which is what stopped BOTH sides from ever reaching the /tl body.
			next.at = q.now + math.Max(next.delay, liveTimerClampMS)
			q.entries = append(q.entries, next)
		}
		if err := r.DrainMicrotasks(200000); err != nil {
			return fired, err
		}
		// Marks the end of one timer's turn on both sides, so the two host-event
		// streams show which turn a piece of continuation work belongs to.
		record("timer.settled", []vm.LiveValue{num(next.id), num(float64(q.stepCount()))})
		if q.Stop != nil && q.Stop() {
			return fired + 1, nil
		}
	}
	return limit, nil
}

func liveTypeOf(v vm.LiveValue) string {
	switch {
	case v.Symbol != nil:
		return "symbol"
	case v.Object != nil:
		if _, ok := v.Object.(vm.LiveCallable); ok {
			return "function"
		}
		return "object"
	}
	switch v.Primitive.Kind {
	case vm.KindNumber:
		return "number"
	case vm.KindString:
		return "string"
	case vm.KindBoolean:
		return "boolean"
	case vm.KindNull:
		return "object"
	}
	return "undefined"
}

func installBootstrapTimerFixture(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) (*bootstrapTimerQueue, error) {
	return installBootstrapTimerFixtureInto(r, record, nil)
}

// installBootstrapTimerFixtureInto installs the timer globals, optionally into
// an EXISTING queue. A same-origin iframe shares one event loop with its page,
// so the second realm's setTimeout/setInterval must enqueue onto the page
// realm's queue rather than a private one.
//
// This existed as a gap: the second realm had no timers at all, so the `t`
// collector's `contentWindow.setInterval` read undefined, the generator took
// its abrupt return, and fields `t`, `v` and `w` — the last three in
// declaration order — were never collected (remaining.md §1.6).
func installBootstrapTimerFixtureInto(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue),
	shared *bootstrapTimerQueue) (*bootstrapTimerQueue, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	queue := shared
	if queue == nil {
		queue = &bootstrapTimerQueue{}
	}
	// Host-internal tasks (worker replies, idle callbacks, media and RTC
	// events) run on the same event loop but take NO window timer id: in
	// Chrome they are not setTimeout calls. Routing them through the window's
	// setTimeout gave the page 7 extra ids (decrypted real bodies rows
	// 114/139: Chrome 49/50, ours 56/57; §11.72).
	internal, err := r.NativeFunction("setTimeout", 2, false, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		fn := vm.LivePrimitive(vm.Undefined())
		if len(a) > 0 {
			fn = a[0]
		}
		delay := 0.0
		if len(a) > 1 {
			if n, err := r.Coercion.ToNumber(a[1]); err == nil && n == n && n > 0 {
				delay = math.Floor(n)
			}
		}
		queue.entries = append(queue.entries, &bootstrapTimerEntry{realm: r, id: -1, fn: fn, delay: delay, at: queue.now + delay})
		return vm.LivePrimitive(vm.Number(-1)), nil
	})
	if err != nil {
		return nil, err
	}
	liveHostTimeouts[r] = vm.LiveValue{Object: internal}
	typeOf := func(v vm.LiveValue) string {
		switch {
		case v.Symbol != nil:
			return "symbol"
		case v.Object != nil:
			if _, ok := v.Object.(vm.LiveCallable); ok {
				return "function"
			}
			return "object"
		}
		switch v.Primitive.Kind {
		case vm.KindNumber:
			return "number"
		case vm.KindString:
			return "string"
		case vm.KindBoolean:
			return "boolean"
		case vm.KindNull:
			return "object"
		}
		return "undefined"
	}
	arg := func(a []vm.LiveValue, i int) vm.LiveValue {
		if i < len(a) {
			return a[i]
		}
		return vm.LivePrimitive(vm.Undefined())
	}
	for _, n := range []string{"setTimeout", "setInterval", "clearTimeout", "clearInterval"} {
		name := n
		// A browser names these functions after the API. The JS side sets the same
		// name explicitly, because an object-literal value infers the name "value".
		// Chrome: setTimeout/setInterval.length 1, clear* 0 (fingerprint audit).
		length := 1.0
		if strings.HasPrefix(name, "clear") {
			length = 0
		}
		f, err := r.NativeFunction(name, length, false, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			if strings.HasPrefix(name, "set") {
				record(name, []vm.LiveValue{str(typeOf(arg(a, 0))), arg(a, 1)})
				queue.nextID++
				if queue.realmIDs == nil {
					queue.realmIDs = map[*vm.LiveCoreRealm]float64{}
				}
				queue.realmIDs[r]++
				id := queue.realmIDs[r]
				// Number(d): NaN/negative clamp to 0, then floor; the delay
				// coercion may run user code and is observed in the trace.
				delay := 0.0
				if liveDefinedValue(arg(a, 1)) {
					n, err := r.Coercion.ToNumber(arg(a, 1))
					if err != nil {
						return vm.LiveValue{}, err
					}
					if n == n && n > 0 {
						delay = math.Floor(n)
					}
				}
				var rest []vm.LiveValue
				if len(a) > 2 {
					rest = append([]vm.LiveValue{}, a[2:]...)
				}
				queue.entries = append(queue.entries, &bootstrapTimerEntry{realm: r, id: id, fn: arg(a, 0), args: rest, delay: delay, at: queue.now + delay, interval: name == "setInterval"})
				return vm.LivePrimitive(vm.Number(id)), nil
			}
			record(name, []vm.LiveValue{arg(a, 0)})
			if liveDefinedValue(arg(a, 0)) {
				id, err := r.Coercion.ToNumber(arg(a, 0))
				if err != nil {
					return vm.LiveValue{}, err
				}
				for i, t := range queue.entries {
					if t.id == id && (t.realm == nil || t.realm == r) {
						queue.entries = append(queue.entries[:i], queue.entries[i+1:]...)
						break
					}
				}
			}
			return vm.LivePrimitive(vm.Undefined()), nil
		})
		if err != nil {
			return nil, err
		}
		if _, err = r.Global.DefineOwnProperty(str(name), vm.LiveProperty{Value: vm.LiveValue{Object: f}, Writable: true, Enumerable: true, Configurable: true}); err != nil {
			return nil, err
		}
	}
	return queue, nil
}

func liveDefinedValue(v vm.LiveValue) bool {
	return v.Object != nil || v.Symbol != nil || v.Primitive.Kind != vm.KindUndefined
}

// Declared crypto fixture: window.crypto.subtle.digest(algorithm, data) records
// the algorithm and the input byte length and returns a pending Promise whose
// job is queued but not run (the sync bootstrap reports before any task). This
// avoids leaking Node's real WebCrypto and keeps both sides identical. The SDK
// reads only subtle.digest in this trace; getRandomValues is added as a
// recorder for completeness but is not reached.
const bootstrapCryptoFixtureJS = `(function(){var hostBuffer=Buffer;var pendingDigest=function(){return new Promise(function(){})};function viewBytes(d){if(d instanceof ArrayBuffer)return hostBuffer.from(d);if(ArrayBuffer.isView(d))return hostBuffer.from(d.buffer,d.byteOffset,d.byteLength);return null}var subtle={digest:function(alg,data){var n=data&&(data.byteLength!==undefined?data.byteLength:data.length);hostEvents.push({api:"crypto.subtle.digest",args:[wire(alg),wire(n)]});var bytes=viewBytes(data);if(bytes&&String(alg)==="SHA-256"){var sum=require("node:crypto").createHash("sha256").update(bytes).digest();var out=new ArrayBuffer(32);new Uint8Array(out).set(sum);return Promise.resolve(out)}return pendingDigest()}};var cryptoObj={subtle:subtle,getRandomValues:function(a){hostEvents.push({api:"crypto.getRandomValues",args:[wire(a&&a.length)]});return a}};Object.defineProperty(globalThis,"crypto",{value:cryptoObj,writable:true,enumerable:true,configurable:true})})();`

func installBootstrapCryptoFixture(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	cryptoObj, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	subtle, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	lengthOf := func(v vm.LiveValue) vm.LiveValue {
		if v.Object == nil {
			return vm.LivePrimitive(vm.Undefined())
		}
		for _, k := range []string{"byteLength", "length"} {
			if got, err := v.Object.Get(str(k)); err == nil && got.Primitive.Kind == vm.KindNumber {
				return got
			}
		}
		return vm.LivePrimitive(vm.Undefined())
	}
	digest, err := r.NativeFunction("digest", 2, false, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		alg := vm.LivePrimitive(vm.Undefined())
		if len(a) > 0 {
			alg = a[0]
		}
		data := vm.LivePrimitive(vm.Undefined())
		if len(a) > 1 {
			data = a[1]
		}
		record("crypto.subtle.digest", []vm.LiveValue{alg, lengthOf(data)})
		// Real SHA-256 of the input bytes (WebCrypto digest == plain SHA-256,
		// confirmed by standard vectors in evidence/2026-10-17/crypto). Other
		// algorithms stay a pending boundary.
		algName, _ := r.Coercion.ToString(alg)
		bytes, ok := vm.LiveReadBytes(data)
		if ok {
			// The /tl payload is whatever the program hashes; retaining every
			// digest input lets the largest one be gzipped and POSTed from Go
			// instead of being reconstructed by guesswork.
			liveDigestInputs = append(liveDigestInputs, append([]byte(nil), bytes...))
		}
		if ok && algName == "SHA-256" {
			sum := sha256.Sum256(bytes)
			buf, err := r.NewArrayBufferBytes(sum[:])
			if err != nil {
				return vm.LiveValue{}, err
			}
			return r.FulfilledPromise(buf)
		}
		return r.NewPendingPromise()
	})
	if err != nil {
		return err
	}
	if err = subtle.Set(str("digest"), vm.LiveValue{Object: digest}); err != nil {
		return err
	}
	getRandom, err := r.NativeFunction("getRandomValues", 1, false, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		arg := vm.LivePrimitive(vm.Undefined())
		if len(a) > 0 {
			arg = a[0]
		}
		record("crypto.getRandomValues", []vm.LiveValue{lengthOf(arg)})
		// FILL the view. This returned the argument untouched, so every byte the
		// program asked for stayed at its initial zero — and the /tl body's 8
		// random IV bytes came out `0000000000000000` where a captured browser
		// body carries `abde2420a9578449`. A degenerate IV is not a declared
		// input, it is a wrong answer from a host API, and it is visible in the
		// one artifact the server reads.
		//
		// The bytes come from r.Random, so this follows the realm's declared
		// randomness policy rather than inventing a second one: pinned for a
		// comparable run, the LCG under LIVE904_RANDOM=vary, and real entropy
		// for a live session. A body that is actually posted must use one of
		// the varying modes.
		if arg.Object != nil {
			if length, e := arg.Object.Get(str("length")); e == nil &&
				length.Object == nil && length.Primitive.Kind == vm.KindNumber {
				// Each element gets random bits across its whole width: a Uint16Array
				// holds 0..65535. Filling one byte per element made Kasada's
				// mean-of-20 Uint16 sample ~94 where Chrome gives ~33000, and that
				// alone rejected an otherwise passing body (split proxy, 2026-10-26).
				span := 256.0
				if bpe, e := arg.Object.Get(str("BYTES_PER_ELEMENT")); e == nil && bpe.Object == nil && bpe.Primitive.Kind == vm.KindNumber && bpe.Primitive.Num >= 1 && bpe.Primitive.Num <= 4 {
					span = math.Pow(2, 8*bpe.Primitive.Num)
				}
				for i := 0; i < int(length.Primitive.Num); i++ {
					byteValue := math.Floor(r.Random() * span)
					if byteValue >= span {
						byteValue = span - 1
					}
					if e = arg.Object.Set(str(strconv.Itoa(i)), vm.LivePrimitive(vm.Number(byteValue))); e != nil {
						return vm.LiveValue{}, e
					}
				}
			}
		}
		return arg, nil
	})
	if err != nil {
		return err
	}
	if err = cryptoObj.Set(str("subtle"), vm.LiveValue{Object: subtle}); err != nil {
		return err
	}
	if err = cryptoObj.Set(str("getRandomValues"), vm.LiveValue{Object: getRandom}); err != nil {
		return err
	}
	_, err = r.Global.DefineOwnProperty(str("crypto"), vm.LiveProperty{Value: vm.LiveValue{Object: cryptoObj}, Writable: true, Enumerable: true, Configurable: true})
	return err
}

// Declared Blob + CompressionStream("gzip") + Response fixture, shared byte for
// byte with the Go host. Observed sync sequence (parent trace): the SDK builds
// a Blob of the payload and reads .size (UTF-8 byte length, computed for real on
// both sides), then new CompressionStream("gzip").writable.getWriter() with
// write()/close(), reads .readable, wraps it in new Response(readable) and calls
// .arrayBuffer(). The gzip output is produced only once the awaited promises
// settle, which the sync bootstrap never drives; so write/close/arrayBuffer
// return pending promises and the generator suspends. This is not a real gzip,
// stream or Fetch implementation; the compressed bytes are an explicit async
// boundary.
const bootstrapStreamFixtureJS = `(function(){
function utf8len(s){var n=0;for(var i=0;i<s.length;i++){var c=s.charCodeAt(i);if(c<0x80)n+=1;else if(c<0x800)n+=2;else if(c>=0xD800&&c<=0xDBFF&&i+1<s.length&&s.charCodeAt(i+1)>=0xDC00&&s.charCodeAt(i+1)<=0xDFFF){n+=4;i++}else n+=3}return n}
function partSize(p){if(typeof p==="string")return utf8len(p);if(p&&p.byteLength!==undefined)return p.byteLength;if(p&&p.length!==undefined&&typeof p!=="function"){return utf8len(String(p))}return utf8len(String(p))}
function Blob(parts,opts){var size=0,text="";if(parts)for(var i=0;i<parts.length;i++){size+=partSize(parts[i]);if(typeof parts[i]==="string")text+=parts[i]}hostEvents.push({api:"Blob",args:[wire(parts?parts.length:0),wire(size)]});hostEvents.__blobText=text;var type=opts&&opts.type?String(opts.type):"";var b={};Object.defineProperty(b,"size",{enumerable:true,get:function(){return size}});Object.defineProperty(b,"type",{enumerable:true,get:function(){return type}});return b}
Object.defineProperty(globalThis,"Blob",{value:Blob,writable:true,enumerable:true,configurable:true});
function pending(){return new Promise(function(){})}
var crcTable=(function(){var t=[];for(var n=0;n<256;n++){var c=n;for(var k=0;k<8;k++)c=c&1?0xEDB88320^(c>>>1):c>>>1;t.push(c>>>0)}return t})();
function crc32(bytes){var c=0xFFFFFFFF;for(var i=0;i<bytes.length;i++)c=crcTable[(c^bytes[i])&0xFF]^(c>>>8);return (c^0xFFFFFFFF)>>>0}
function gzipStored(bytes){try{if(typeof require==="function"){var __z=require("node:zlib");var __b=__z.gzipSync(Buffer.from(bytes));var __buf=new ArrayBuffer(__b.length);new Uint8Array(__buf).set(__b);return __buf}}catch(e){}var out=[0x1f,0x8b,8,0,0,0,0,0,0,0xff];var pos=0;do{var n=Math.min(65535,bytes.length-pos);var last=pos+n>=bytes.length;out.push(last?1:0,n&0xff,(n>>8)&0xff,(~n)&0xff,((~n)>>8)&0xff);for(var i=0;i<n;i++)out.push(bytes[pos+i]);pos+=n}while(pos<bytes.length);var c=crc32(bytes),l=bytes.length>>>0;out.push(c&0xff,(c>>>8)&0xff,(c>>>16)&0xff,(c>>>24)&0xff,l&0xff,(l>>>8)&0xff,(l>>>16)&0xff,(l>>>24)&0xff);var buf=new ArrayBuffer(out.length);new Uint8Array(buf).set(out);return buf}
function chunkBytes(d){if(d instanceof ArrayBuffer)return new Uint8Array(d);if(ArrayBuffer.isView(d))return new Uint8Array(d.buffer,d.byteOffset,d.byteLength);return new Uint8Array(0)}
function CompressionStream(fmt){hostEvents.push({api:"CompressionStream",args:[wire(fmt)]});var collected=[];var readable={__streamReadable:true,__collected:collected};var writer={write:function(chunk){var b=chunkBytes(chunk);for(var i=0;i<b.length;i++)collected.push(b[i]);hostEvents.push({api:"CompressionStream.write",args:[wire(collected.length)]});return Promise.resolve(undefined)},close:function(){hostEvents.push({api:"CompressionStream.close",args:[wire(collected.length)]});return Promise.resolve(undefined)},releaseLock:function(){}};var writable={getWriter:function(){return writer}};return {writable:writable,readable:readable}}
Object.defineProperty(globalThis,"CompressionStream",{value:CompressionStream,writable:true,enumerable:true,configurable:true});
function Response(body){hostEvents.push({api:"Response",args:[wire(body&&body.__streamReadable?"readable":typeof body)]});var source=body&&body.__streamReadable?body.__collected:null;return {arrayBuffer:function(){if(!source){hostEvents.push({api:"Response.arrayBuffer",args:[wire("no-stream")]});return pending()}var gz=gzipStored(source);hostEvents.push({api:"Response.arrayBuffer",args:[wire(source.length),wire(gz.byteLength)]});return Promise.resolve(gz)}}}
Object.defineProperty(globalThis,"Response",{value:Response,writable:true,enumerable:true,configurable:true});
})();`

// Go side of the Blob/CompressionStream/Response fixture. Blob.size is real
// UTF-8 byte length; the stream/Response async results are pending promises.
func installBootstrapStreamFixture(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	num := func(n float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(n)) }
	undef := vm.LivePrimitive(vm.Undefined())
	native := func(name string, length float64, body func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)) (vm.LiveValue, error) {
		f, err := r.NativeFunction(name, length, true, body)
		return vm.LiveValue{Object: f}, err
	}
	utf8len := func(units []uint16) int {
		n := 0
		for i := 0; i < len(units); i++ {
			c := units[i]
			switch {
			case c < 0x80:
				n++
			case c < 0x800:
				n += 2
			case c >= 0xD800 && c <= 0xDBFF && i+1 < len(units) && units[i+1] >= 0xDC00 && units[i+1] <= 0xDFFF:
				n += 4
				i++
			default:
				n += 3
			}
		}
		return n
	}
	partSize := func(p vm.LiveValue) (int, error) {
		if p.Object != nil {
			if bl, err := p.Object.Get(str("byteLength")); err == nil && bl.Primitive.Kind == vm.KindNumber {
				return int(bl.Primitive.Num), nil
			}
		}
		s, err := r.Coercion.ToString(p)
		if err != nil {
			return 0, err
		}
		return utf8len(vm.UTF16Units(s)), nil
	}
	pending := func() (vm.LiveValue, error) { return r.NewPendingPromise() }
	// Blob
	blob, err := native("Blob", 0, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		size := 0
		count := 0
		blobText := ""
		// WebIDL sequence<BlobPart>: GetMethod(parts, @@iterator) first, and a
		// non-iterable object is a TypeError. Real body row 288 logs exactly
		// one read, Symbol.iterator, for a Proxy over a plain object.
		if len(args) > 0 && args[0].Object == nil && args[0].Symbol == nil &&
			args[0].Primitive.Kind != vm.KindUndefined {
			return vm.LiveValue{}, r.Coercion.TypeError("Failed to construct 'Blob': The provided value cannot be converted to a sequence.")
		}
		if len(args) > 0 && args[0].Object != nil {
			iterator, err := args[0].Object.Get(vm.LiveIteratorKey())
			if err != nil {
				return vm.LiveValue{}, err
			}
			if iterator.Object == nil {
				return vm.LiveValue{}, r.Coercion.TypeError("Failed to construct 'Blob': The object must have a callable @@iterator property.")
			}
			l, err := args[0].Object.Get(str("length"))
			if err != nil {
				return vm.LiveValue{}, err
			}
			count = int(l.Primitive.Num)
			for i := 0; i < count; i++ {
				p, err := args[0].Object.Get(str(fmt.Sprint(i)))
				if err != nil {
					return vm.LiveValue{}, err
				}
				n, err := partSize(p)
				if err != nil {
					return vm.LiveValue{}, err
				}
				if p.Object == nil && p.Primitive.Kind == vm.KindString {
					blobText += p.Primitive.Str
				}
				size += n
			}
		}
		// The worker's source is a Blob of program text; retaining it lets
		// URL.createObjectURL -> new Worker(url) recover what the worker runs.
		liveLastBlobText = blobText
		record("Blob", []vm.LiveValue{num(float64(count)), num(float64(size))})
		typeStr := ""
		if len(args) > 1 && args[1].Object != nil {
			// BlobPropertyBag members in WebIDL (lexicographic) order.
			if _, err := args[1].Object.Get(str("endings")); err != nil {
				return vm.LiveValue{}, err
			}
			t, err := args[1].Object.Get(str("type"))
			if err != nil {
				return vm.LiveValue{}, err
			}
			if t.Primitive.Kind == vm.KindString {
				typeStr = t.Primitive.Str
			}
		}
		o, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return vm.LiveValue{}, err
		}
		sizeGetter, err := native("get size", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) { return num(float64(size)), nil })
		if err != nil {
			return vm.LiveValue{}, err
		}
		if _, err = o.DefineOwnProperty(str("size"), vm.LiveProperty{Accessor: true, Getter: sizeGetter, Enumerable: true}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = o.Set(str("type"), str(typeStr)); err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: o}, nil
	})
	if err != nil {
		return err
	}
	if _, err = r.Global.DefineOwnProperty(str("Blob"), vm.LiveProperty{Value: blob, Writable: true, Enumerable: true, Configurable: true}); err != nil {
		return err
	}
	// CompressionStream: each stream's readable maps to its collected bytes so
	// Response(readable).arrayBuffer() can return gzip(collected).
	streamBytes := map[vm.LiveObject]*[]byte{}
	method := func(obj *vm.LiveOrdinaryObject, name string, body func() (vm.LiveValue, error)) error {
		f, err := native(name, 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) { return body() })
		if err != nil {
			return err
		}
		return obj.Set(str(name), f)
	}
	cs, err := native("CompressionStream", 0, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		fmtArg := undef
		if len(args) > 0 {
			fmtArg = args[0]
		}
		record("CompressionStream", []vm.LiveValue{fmtArg})
		writer, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return vm.LiveValue{}, err
		}
		// write() collects the chunk bytes and resolves; close() finalizes.
		// Response.arrayBuffer() later returns gzip(collected) for this stream.
		collected := new([]byte)
		closed := new(bool)
		writeFn, err := r.NativeFunction("write", 1, false, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			if len(a) > 0 {
				if b, ok := vm.LiveReadBytes(a[0]); ok {
					*collected = append(*collected, b...)
				}
			}
			record("CompressionStream.write", []vm.LiveValue{num(float64(len(*collected)))})
			return r.FulfilledPromise(undef)
		})
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = writer.Set(str("write"), vm.LiveValue{Object: writeFn}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(writer, "close", func() (vm.LiveValue, error) {
			*closed = true
			record("CompressionStream.close", []vm.LiveValue{num(float64(len(*collected)))})
			return r.FulfilledPromise(undef)
		}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(writer, "releaseLock", func() (vm.LiveValue, error) { return undef, nil }); err != nil {
			return vm.LiveValue{}, err
		}
		writable, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return vm.LiveValue{}, err
		}
		getWriter, err := native("getWriter", 0, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) { return vm.LiveValue{Object: writer}, nil })
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = writable.Set(str("getWriter"), getWriter); err != nil {
			return vm.LiveValue{}, err
		}
		readable, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = readable.Set(str("__streamReadable"), vm.LivePrimitive(vm.Bool(true))); err != nil {
			return vm.LiveValue{}, err
		}
		streamBytes[readable] = collected
		result, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = result.Set(str("writable"), vm.LiveValue{Object: writable}); err != nil {
			return vm.LiveValue{}, err
		}
		if err = result.Set(str("readable"), vm.LiveValue{Object: readable}); err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: result}, nil
	})
	if err != nil {
		return err
	}
	if _, err = r.Global.DefineOwnProperty(str("CompressionStream"), vm.LiveProperty{Value: cs, Writable: true, Enumerable: true, Configurable: true}); err != nil {
		return err
	}
	// Response
	resp, err := native("Response", 0, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		kind := "undefined"
		if len(args) > 0 && args[0].Object != nil {
			if v, err := args[0].Object.Get(str("__streamReadable")); err == nil && v.Primitive.Kind == vm.KindBoolean && v.Primitive.Bool {
				kind = "readable"
			} else {
				kind = "object"
			}
		}
		record("Response", []vm.LiveValue{str(kind)})
		// Remember which stream buffer this Response wraps, if any.
		var source *[]byte
		if len(args) > 0 && args[0].Object != nil {
			source = streamBytes[args[0].Object]
		}
		o, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return vm.LiveValue{}, err
		}
		if err = method(o, "arrayBuffer", func() (vm.LiveValue, error) {
			if source == nil {
				record("Response.arrayBuffer", []vm.LiveValue{str("no-stream")})
				return pending()
			}
			gz := gzipStored(*source)
			record("Response.arrayBuffer", []vm.LiveValue{num(float64(len(*source))), num(float64(len(gz)))})
			buf, err := r.NewArrayBufferBytes(gz)
			if err != nil {
				return vm.LiveValue{}, err
			}
			return r.FulfilledPromise(buf)
		}); err != nil {
			return vm.LiveValue{}, err
		}
		return vm.LiveValue{Object: o}, nil
	})
	if err != nil {
		return err
	}
	_, err = r.Global.DefineOwnProperty(str("Response"), vm.LiveProperty{Value: resp, Writable: true, Enumerable: true, Configurable: true})
	return err
}

// Declared window-level fingerprint getters (read as globals) and URL with
// createObjectURL. outerHeight/outerWidth/innerHeight/innerWidth and
// devicePixelRatio are synthetic numbers; URL.createObjectURL(blob) records the
// call and returns a stable blob: URL string. Shared byte for byte with Go.
var bootstrapWindowGetters = map[string]float64{
	// /fp runs in p.js's hidden 0x0 iframe: the decrypted real body reports
	// innerWidth/innerHeight 0 where the fixture said 1920/969, and the
	// parent window's outer size 1200x1274 (2026-10-25, same row matching).
	"outerHeight": 1274.0, "outerWidth": 1200.0, "innerHeight": 0.0, "innerWidth": 0.0, "devicePixelRatio": 1.0,
}

func bootstrapWindowFixtureJS() string {
	var b strings.Builder
	keys := make([]string, 0, len(bootstrapWindowGetters))
	for k := range bootstrapWindowGetters {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		// Setter as well as getter, matching the Go side and Chrome's
		// [Replaceable] behaviour; see installBootstrapWindowFixture.
		fmt.Fprintf(&b, `Object.defineProperty(globalThis,%q,{enumerable:true,configurable:true,get:function(){hostEvents.push({api:%q,args:[]});return %v},set:function(v){hostEvents.push({api:%q,args:[wire(v)]});Object.defineProperty(globalThis,%q,{value:v,writable:true,enumerable:true,configurable:true})}});`,
			k, k, bootstrapWindowGetters[k], k+"=", k)
	}
	// URL comes from its own fixture now: the jailbreak sweep calls new URL(...)
	// and needs a constructor that throws Chrome's TypeError.
	b.WriteString(bootstrapURLFixtureJS2())
	return b.String()
}

func installBootstrapWindowFixture(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	// The global IS the Window instance, so it carries the Window brand the
	// dimension accessors check for. Without this every read of innerWidth
	// through the global would throw Illegal invocation.
	liveBrandInstance("Window", r.Global)
	keys := make([]string, 0, len(bootstrapWindowGetters))
	for k := range bootstrapWindowGetters {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		name, value := k, bootstrapWindowGetters[k]
		// Brand-checked on Window, like the navigator and screen accessors:
		// MEASURED, getOwnPropertyDescriptor(window,"innerWidth").get.call({})
		// throws "Illegal invocation" in Chrome.
		getter, err := r.NativeFunction("get", 0, false, func(this vm.LiveValue, _ []vm.LiveValue) (vm.LiveValue, error) {
			if err := liveCheckBrand(r, "Window", this); err != nil {
				record(name+":illegal-invocation", nil)
				return vm.LiveValue{}, err
			}
			record(name, nil)
			return vm.LivePrimitive(vm.Number(value)), nil
		})
		if err != nil {
			return err
		}
		// Chrome gives these a SETTER as well as a getter. MEASURED on the live
		// /fp page: getOwnPropertyDescriptor(window,"innerWidth") is
		// "getter+setter enum conf", and the same for innerHeight, outerWidth,
		// outerHeight, devicePixelRatio, screenX and scrollX. They are
		// [Replaceable] in the HTML spec, so the setter redefines the property as
		// a plain data value rather than being ignored.
		//
		// This was a measured gap with a named consequence: the SDK's `spd` check
		// reports the descriptors of availWidth/availHeight/width/height and
		// inner/outer width/height, and with a Setter of undefined it reported
		// all eight as "n/a". Chrome answers "n/a" for the four screen entries
		// (they live on Screen.prototype, which the fixture already matches) and
		// a getter+setter for the four window ones.
		setter, err := r.NativeFunction("set", 1, false, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
			record(name+"=", args)
			replacement := vm.LivePrimitive(vm.Undefined())
			if len(args) > 0 {
				replacement = args[0]
			}
			_, err := r.Global.DefineOwnProperty(str(name), vm.LiveProperty{
				Value: replacement, Writable: true, Enumerable: true, Configurable: true})
			return vm.LivePrimitive(vm.Undefined()), err
		})
		if err != nil {
			return err
		}
		if _, err = r.Global.DefineOwnProperty(str(k), vm.LiveProperty{Accessor: true, Getter: vm.LiveValue{Object: getter}, Setter: vm.LiveValue{Object: setter}, Enumerable: true, Configurable: true}); err != nil {
			return err
		}
	}
	urlObj, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	createObjectURL, err := r.NativeFunction("createObjectURL", 1, false, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		kind := "undefined"
		if len(args) > 0 {
			if args[0].Object != nil {
				kind = "object"
			} else if args[0].Primitive.Kind != vm.KindUndefined {
				kind = "primitive"
			}
		}
		// A DISTINCT url per call, in Chrome's form, and the blob's text is
		// registered so a fetch of the url can answer it.
		//
		// This returned one CONSTANT url for every blob, which is wrong twice
		// over. REA's capture of the real /fp page records two blob fetches at
		// two DIFFERENT urls (`blob:https://k.twitchcdn.net/821a7c8e-…` and
		// `…/6d205764-…`), so colliding them is observable; and the form was
		// `blob:fixture/<uuid>` where Chrome uses `blob:<origin>/<uuid>`.
		// Without the text registered, `fetch(blobURL)` could not answer at
		// all — and real Chrome fetches both.
		liveBlobCounter++
		url := fmt.Sprintf("blob:%s/%08x-0000-4000-8000-%012x",
			bootstrapBrowserFixture["location"]["origin"], liveBlobCounter, liveBlobCounter)
		liveBlobBodies[url] = liveLastBlobText
		record("URL.createObjectURL", []vm.LiveValue{str(kind), str(url)})
		return str(url), nil
	})
	if err != nil {
		return err
	}
	if err = urlObj.Set(str("createObjectURL"), vm.LiveValue{Object: createObjectURL}); err != nil {
		return err
	}
	revoke, err := r.NativeFunction("revokeObjectURL", 1, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
		record("URL.revokeObjectURL", nil)
		return vm.LivePrimitive(vm.Undefined()), nil
	})
	if err != nil {
		return err
	}
	if err = urlObj.Set(str("revokeObjectURL"), vm.LiveValue{Object: revoke}); err != nil {
		return err
	}
	// URL is installed by installBootstrapURLFixture as a real constructor.
	_ = urlObj
	return installBootstrapURLFixture(r, record)

}

// Declared recording XMLHttpRequest, shared with the Go host. It captures
// open(method,url,async), setRequestHeader(name,value) and send(body) as host
// events, then leaves the request pending (no server response is driven here),
// matching the isolated profile. This is not a real transport; it reveals the
// request the SDK assembles. readyState stays 1 after open; status 0.
const bootstrapXHRFixtureJS = `(function(){
function XMLHttpRequest(){this.readyState=0;this.status=0;this.responseText="";this.response=""}var XHR=XMLHttpRequest;
XHR.prototype.open=function(method,url,async){hostEvents.push({api:"xhr.open",args:[wire(String(method)),wire(String(url)),wire(async!==false)]});this.readyState=1};
XHR.prototype.setRequestHeader=function(name,value){hostEvents.push({api:"xhr.setRequestHeader",args:[wire(String(name)),wire(String(value))]})};
XHR.prototype.send=function(body){var b=body==null?null:(typeof body==="string"?body:(body&&body.byteLength!==undefined?"[bytes:"+body.byteLength+"]":String(body)));hostEvents.push({api:"xhr.send",args:[wire(b)]})};
XHR.prototype.abort=function(){hostEvents.push({api:"xhr.abort",args:[]})};
XHR.prototype.getAllResponseHeaders=function(){return ""};
XHR.prototype.getResponseHeader=function(){return null};
XHR.prototype.addEventListener=function(t){hostEvents.push({api:"xhr.addEventListener",args:[wire(String(t))]})};
Object.defineProperty(globalThis,"XMLHttpRequest",{value:XHR,writable:true,enumerable:false,configurable:true})})();`

type liveCapturedXHR struct {
	Method, URL string
	Headers     map[string]string
	Body        []byte
	Object      vm.LiveObject
	Listeners   map[string][]vm.LiveValue
	AtSend      map[string]any
	Complete    func(int, http.Header, []byte) error
	Completed   *bool
}

var liveCapturedXHRs []liveCapturedXHR

func installBootstrapXHRFixture(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	requests := map[vm.LiveObject]*liveCapturedXHR{}
	responses := map[vm.LiveObject]http.Header{}
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	num := func(n float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(n)) }
	undef := vm.LivePrimitive(vm.Undefined())
	arg := func(a []vm.LiveValue, i int) vm.LiveValue {
		if i < len(a) {
			return a[i]
		}
		return undef
	}
	coerce := func(v vm.LiveValue) (string, error) {
		if v.Primitive.Kind == vm.KindUndefined && v.Object == nil && v.Symbol == nil {
			return "undefined", nil
		}
		return r.Coercion.ToString(v)
	}
	proto, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	method := func(name string, length float64, body func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error)) error {
		f, err := r.NativeFunction(name, length, false, body)
		if err != nil {
			return err
		}
		return proto.Set(str(name), vm.LiveValue{Object: f})
	}
	if err = method("open", 3, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		m, err := coerce(arg(a, 0))
		if err != nil {
			return vm.LiveValue{}, err
		}
		u, err := coerce(arg(a, 1))
		if err != nil {
			return vm.LiveValue{}, err
		}
		async := true
		if len(a) > 2 && a[2].Primitive.Kind == vm.KindBoolean {
			async = a[2].Primitive.Bool
		}
		record("xhr.open", []vm.LiveValue{str(m), str(u), vm.LivePrimitive(vm.Bool(async))})
		request := requests[this.Object]
		if request == nil {
			request = &liveCapturedXHR{Object: this.Object, Listeners: map[string][]vm.LiveValue{}}
			requests[this.Object] = request
		}
		request.Method, request.URL, request.Headers = m, u, map[string]string{}
		if this.Object != nil {
			_ = this.Object.Set(str("readyState"), num(1))
		}
		return undef, nil
	}); err != nil {
		return err
	}
	if err = method("setRequestHeader", 2, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		name, err := coerce(arg(a, 0))
		if err != nil {
			return vm.LiveValue{}, err
		}
		value, err := coerce(arg(a, 1))
		if err != nil {
			return vm.LiveValue{}, err
		}
		record("xhr.setRequestHeader", []vm.LiveValue{str(name), str(value)})
		if request := requests[this.Object]; request != nil {
			request.Headers[name] = value
		}
		return undef, nil
	}); err != nil {
		return err
	}
	if err = method("send", 1, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
		body := arg(a, 0)
		if request := requests[this.Object]; request != nil {
			capture := *request
			capture.AtSend = liveXHRResponseSurface(capture)
			capture.Headers = make(map[string]string, len(request.Headers))
			for name, value := range request.Headers {
				capture.Headers[name] = value
			}
			if bytes, ok := vm.LiveReadBytes(body); ok {
				capture.Body = append([]byte{}, bytes...)
			} else if body.Object == nil && body.Primitive.Kind == vm.KindString {
				capture.Body = []byte(body.Primitive.Str)
			}
			liveCapturedXHRs = append(liveCapturedXHRs, capture)
		}
		var desc vm.LiveValue
		switch {
		case body.Object == nil && body.Primitive.Kind == vm.KindNull:
			desc = vm.LivePrimitive(vm.Null())
		case body.Primitive.Kind == vm.KindString:
			desc = body
		case body.Object != nil:
			if bl, err := body.Object.Get(str("byteLength")); err == nil && bl.Primitive.Kind == vm.KindNumber {
				desc = str(fmt.Sprintf("[bytes:%d]", int(bl.Primitive.Num)))
			} else {
				s, err := r.Coercion.ToString(body)
				if err != nil {
					return vm.LiveValue{}, err
				}
				desc = str(s)
			}
		default:
			desc = str("undefined")
		}
		record("xhr.send", []vm.LiveValue{desc})
		return undef, nil
	}); err != nil {
		return err
	}
	for _, n := range []string{"abort", "getAllResponseHeaders", "getResponseHeader", "addEventListener"} {
		name := n
		length := 0.0
		if name == "addEventListener" || name == "getResponseHeader" {
			length = 1
		}
		if err = method(name, length, func(this vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
			if name == "addEventListener" {
				t, _ := coerce(arg(a, 0))
				record("xhr.addEventListener", []vm.LiveValue{str(t)})
				if request := requests[this.Object]; request != nil {
					request.Listeners[t] = append(request.Listeners[t], arg(a, 1))
				}
			}
			if name == "getAllResponseHeaders" {
				if headers := responses[this.Object]; headers != nil {
					names := make([]string, 0, len(headers))
					for key := range headers {
						if !strings.EqualFold(key, "Set-Cookie") {
							names = append(names, strings.ToLower(key))
						}
					}
					sort.Strings(names)
					var text strings.Builder
					for _, key := range names {
						text.WriteString(key + ": " + strings.Join(headers.Values(key), ", ") + "\r\n")
					}
					return str(text.String()), nil
				}
				return str(""), nil
			}
			if name == "getResponseHeader" {
				key, err := coerce(arg(a, 0))
				if err != nil {
					return vm.LiveValue{}, err
				}
				record("xhr.getResponseHeader", []vm.LiveValue{str(key)})
				if headers := responses[this.Object]; headers != nil && !strings.EqualFold(key, "Set-Cookie") {
					if values := headers.Values(key); len(values) > 0 {
						return str(strings.Join(values, ", ")), nil
					}
				}
				return vm.LivePrimitive(vm.Null()), nil
			}
			return undef, nil
		}); err != nil {
			return err
		}
	}
	ctor, err := r.NativeFunction("XMLHttpRequest", 0, true, func(this vm.LiveValue, _ []vm.LiveValue) (vm.LiveValue, error) {
		o, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: proto}, r.Coercion)
		if err != nil {
			return vm.LiveValue{}, err
		}
		for _, p := range []struct {
			k string
			v vm.LiveValue
		}{{"readyState", num(0)}, {"status", num(0)}, {"responseText", str("")}, {"response", str("")}} {
			if err = o.Set(str(p.k), p.v); err != nil {
				return vm.LiveValue{}, err
			}
		}
		completed := false
		request := &liveCapturedXHR{Object: o, Listeners: map[string][]vm.LiveValue{}, Completed: &completed}
		request.Complete = func(status int, headers http.Header, body []byte) error {
			if completed {
				return fmt.Errorf("XHR completion already delivered")
			}
			responses[o] = headers.Clone()
			completed = true
			return liveCompleteRecordedXHR(r, request, status, body, record)
		}
		requests[o] = request
		return vm.LiveValue{Object: o}, nil
	})
	if err != nil {
		return err
	}
	if _, err = ctor.DefineOwnProperty(str("prototype"), vm.LiveProperty{Value: vm.LiveValue{Object: proto}}); err != nil {
		return err
	}
	// Chrome has the interface objects non-enumerable; enumerable here is what
	// ltk reported as an injected global.
	_, err = r.Global.DefineOwnProperty(str("XMLHttpRequest"), vm.LiveProperty{Value: vm.LiveValue{Object: ctor}, Writable: true, Configurable: true})
	return err
}

// gzipStored produces the bytes real Chrome's CompressionStream("gzip") emits.
//
// It used to emit STORED (uncompressed) deflate blocks with OS byte 0xff, and
// the note here defended that as deliberate: "Both the Node oracle and Go
// produce it byte for byte, which a real deflate (zlib vs Go flate) would not."
// That traded away the only thing that matters. The SDK has a compression probe
// that reads this header FIELD BY FIELD — the decoded check is
// `{"h":"1f8b08000000000000ff","o":255,"x":0,"f":"?","c":"a","b":1,...}`, so it
// reads the ten header bytes, the OS byte on its own, and the input char "a" —
// and both the OS byte and the block type were wrong against a browser.
//
// MEASURED, real Google Chrome 155.0.8059.85, navigator.webdriver false
// (evidence/2026-10-20/gzip): gzip of the single byte "a" is 21 bytes,
// `1f8b 08 00 00000000 00 13 | 4b0400 | 43beb7e8 | 01000000` — OS byte **0x13**,
// XFL 0, a real fixed-Huffman deflate block, not a stored one. Ours was 24
// bytes with OS 0xff. Chrome's values for "" and "abc" are pinned in
// livegzip_test.go as well.
//
// Fidelity to the browser wins over byte-parity with the Node oracle here,
// because this header is data the server judges. The parity the old note
// protected is now a recorded divergence: the JS twin still emits stored blocks
// (it has no zlib in that context), so the two hosts no longer agree on these
// bytes. That is a deliberate, recorded trade, not an oversight.
func gzipStored(data []byte) []byte {
	out := []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0x13}
	var body bytes.Buffer
	// Level 7+ is where Go's flate stops preferring a STORED block for small
	// inputs and emits a real fixed-Huffman block, which is what zlib does.
	// KNOWN REMAINING DIFFERENCE, measured and not papered over: for "a" zlib
	// emits `4b 04 00` (one block, BFINAL set on it) while Go emits
	// `4a 04 0c 00` (a non-final block plus a trailing empty final block), so
	// our body is one byte longer and the bits differ. Go's flate does not
	// expose BFINAL, so matching that exactly needs a hand-written deflate
	// encoder. The probe reads the first TEN bytes as `h` plus the OS byte as
	// `o`, both of which are now exact; the body framing is the open part.
	w, err := flate.NewWriter(&body, flate.BestCompression)
	if err == nil {
		if _, err = w.Write(data); err == nil {
			err = w.Close()
		}
	}
	if err != nil {
		// An explicit boundary rather than a silently different stream.
		panic("gzip fixture: deflate failed: " + err.Error())
	}
	out = append(out, body.Bytes()...)
	out = binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(data))
	out = binary.LittleEndian.AppendUint32(out, uint32(len(data)))
	return out
}

// stepCount reports the kernel step index, or -1 when no provider is wired, the
// same sentinel the JS side uses when its step log is out of scope.
func (q *bootstrapTimerQueue) stepCount() int {
	if q.Steps == nil {
		return -1
	}
	return q.Steps()
}

// liveTimerClampMS is the HTML nested-timer clamp. A browser never runs a
// zero-delay interval back to back at the same instant; the virtual-time loop
// has to clamp the same way or the interval starves the queue.
const liveTimerClampMS = 4

// liveDigestInputs retains every byte slice the program passes to
// crypto.subtle.digest. The 904/917 /tl body is a compressed serialisation of
// the fingerprint envelope, and the program hashes that envelope on its way to
// the send, so the largest digest input is the payload itself rather than
// something that merely resembles it.
var liveDigestInputs [][]byte
