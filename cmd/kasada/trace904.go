package main

// Drive the ORIGINAL 904 program under Node with a logging copy of its own
// dispatch loop m(). The loop body is the shipped one; only a (pc, opcode)
// log and a step cap are added, so the opcode sequence is the oracle for the
// pure-Go run. Nothing is replayed into Go from here except the comparison.
import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The shipped loop is:
//
//	function m(e){var n=[s,[M,W],t,u];var r=[j,D,h,m,L,G];
//	  while(true){var T,E;var i=void 0;i=u[t[e.R[0]++]];
//	    try{var N=i(e,X,B,f,n,r);if(N===null){break}}catch(o){D(e,o)}}}
//
// The probe below keeps every one of those operations and adds only logging.

func traceLive904(input, out, at, scenario string, delayedKey uint16, limit int) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	text := string(b)
	const tail = "m(I)})();"
	if strings.Count(text, tail) != 1 {
		return fmt.Errorf("unsupported 904 wrapper: unique entry invocation absent")
	}
	atMS := time.Now().UnixMilli()
	if at != "" {
		when, err := time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return err
		}
		atMS = when.UnixMilli()
	}
	if limit <= 0 {
		limit = 4000
	}
	// LIVE904_LOG_WINDOW=<from>-<to> emits that slice of the log instead of the
	// tail, so the async-phase differential can read the original's steps from
	// a chosen index (remaining.md §8).
	logFrom, logTo := 0, 0
	if setting := strings.TrimSpace(os.Getenv("LIVE904_LOG_WINDOW")); setting != "" {
		if lo, hi, ok := strings.Cut(setting, "-"); ok {
			a, errA := strconv.Atoi(strings.TrimSpace(lo))
			b, errB := strconv.Atoi(strings.TrimSpace(hi))
			if errA != nil || errB != nil || b <= a {
				return fmt.Errorf("LIVE904_LOG_WINDOW must be <from>-<to> with to > from, got %q", setting)
			}
			logFrom, logTo = a, b
		}
	}
	probe := strings.NewReplacer("TRACE_LIMIT", fmt.Sprint(limit), "DELAYED_KEY", fmt.Sprint(delayedKey),
		"TIMER_LIMIT", fmt.Sprint(live904TimerLimit),
		"LOG_FROM", fmt.Sprint(logFrom), "LOG_TO", fmt.Sprint(logTo)).
		Replace(live904TraceProbe)
	// The declared clock advances with the virtual timer queue: a callback due
	// at +500ms runs when the clock has moved 500ms, as it does in a browser.
	// A frozen Date.now left the program waiting for time that never passed.
	// hostNow is the timer fixture's var, hoisted, so this reads it at call time.
	clock := fmt.Sprintf(`function hostClockNow(){return %d+(typeof hostNow==="number"?hostNow:0)}`+
		`Date=(function(R){function D(){if(arguments.length)return new R(arguments[0]);return new R(hostClockNow())}`+
		`D.now=function(){return hostClockNow()};D.prototype=R.prototype;D.parse=R.parse;D.UTC=R.UTC;return D})(Date);`, atMS)
	// "boot" gives the minimal window the first traces used; "globalthis" gives
	// the Node global as window, the same shape the 522 oracle used, so the
	// original reaches the same realm depth the Go core realm provides.
	// The live /fp page sets KPSDK.start, not scriptStart (fp-page.json).
	head := `var window={Promise:Promise};var KPSDK={now:function(){return 0},start:0,scriptStart:0};`
	// Top-level var is module-scoped in Node, so window.window would be
	// undefined; the Go runner installs window on the global, and a browser has
	// window.window, so install it on globalThis here too.
	// The shared DOM fixture replaces globalThis.console with a recorder, so the
	// real logger is captured before any fixture installs.
	// Math.random is pinned because the prelude derives its 28-letter metadata
	// key L from it; without a declared value the key differs every run and no
	// comparison with Go is possible. The Go runner derives L the same way from
	// the same constant.
	// A module-scoped var, not a global property: the program enumerates
	// Object.getOwnPropertyNames(window) and a helper global would appear there.
	const globalHead = `var __emit=console.log.bind(console);` +
		`globalThis.window=globalThis;globalThis.Promise=Promise;` +
		`globalThis.KPSDK={now:function(){return 0},start:0,scriptStart:0};` +
		`Math.random=function(){return 0.125};`
	// The SDK can look for Node by probing process, so it is hidden — but only
	// after the fixtures have installed, because the shared parent fixture
	// registers a process.on handler at load time.
	const hideProcess = `globalThis.process=void 0;`
	switch scenario {
	case "globalthis":
		head = hideProcess + globalHead
	case "fingerprint":
		// The same declared fixture stack the 522 parent+fingerprint oracle uses,
		// composed in the same order. Its Go counterparts are installed by
		// -mode run-live904-go -scenario fingerprint, so the two realms are
		// declared identically and the step comparison stays meaningful.
		// contentWindow is a real second realm here, matching the Go fixture.
		iframe := live904IframeRealmHostJS()
		// Node.s own fetch is undici, and touching it adds undici symbols to
		// globalThis, which the program sees through
		// Object.getOwnPropertySymbols(window). A browser has only
		// Symbol(Symbol.toStringTag) there, so fetch is replaced by a declared
		// stub with Node.s own descriptor shape before anything can touch it.
		const declaredFetch = `(function(){` +
			// Node backs fetch and friends with undici behind lazy getters, and the
			// first access adds undici symbols to globalThis. The program reads
			// Object.getOwnPropertySymbols(window), where a browser carries only
			// Symbol(Symbol.toStringTag). So they are initialised here and the
			// internal symbols removed before the SDK can look.
			// Node attaches non-configurable undici symbols to globalThis that no
			// browser has and that cannot be deleted. A declared
			// getOwnPropertySymbols hides them for the global object only, so the
			// list the program reads is the browser.s: just Symbol.toStringTag.
			`var realSymbols=Object.getOwnPropertySymbols;` +
			`Object.defineProperty(Object,"getOwnPropertySymbols",{value:function getOwnPropertySymbols(t){` +
			`var out=realSymbols(t);` +
			`if (t===globalThis) return out.filter(function(s){return String(s).indexOf("Symbol(undici.")!==0});` +
			`return out},writable:true,enumerable:false,configurable:true});` +
			// A throwing stub here was a MEASURED divergence: the async
			// differential is identical for 35,711 steps and splits at 35,712,
			// where this throw sent the program down an error path while the Go
			// realm answered the Cloudflare trace for real (remaining.md §8.1).
			// liveFetchJS() is the twin of installLiveFetch, rendered from the
			// same body and Response tables, so the two hosts take the same
			// branch and the comparison past 35,711 means something.
			`var f=function fetch(){throw new TypeError("declared fetch host boundary")};` +
			`Object.defineProperty(globalThis,"fetch",{value:f,writable:true,enumerable:true,configurable:true})})();`
		head = globalHead + declaredFetch + liveFetchJS() + live904FixtureWireJS + iframe + bootstrapParentReferenceHost +
			bootstrapBrowserFixtureJS() + bootstrapTimerFixtureJS + bootstrapCryptoFixtureJS +
			bootstrapStreamFixtureJS + bootstrapFileFixtureJS + bootstrapWindowFixtureJS() + bootstrapXHRFixtureJS +
			bootstrapDOMFixtureJS() + bootstrapBrowserProtoJS() + bootstrapEventTargetJS + bootstrapMediaFixtureJS() + bootstrapAudioFixtureJS() + liveWebRTCJS() +
			// Chrome's on-device AI constructors, the twin of installLiveAIAPIs.
			// Without it the oracle dies on the `.bind` of an undefined
			// `Summarizer.availability` — the very throw §2.31d fixed on the Go
			// side only, which is why the async phase has never had a reference
			// run (remaining.md §5k). MUST come before the window surface and
			// align passes, which leave names already present alone.
			liveAIAPIsJS() + liveAbortControllerJS() + liveWebGPUJS() + bootstrapWindowSurfaceJS() + bootstrapDateClockJS +
			bootstrapNodeOnlyGlobalsJS() + bootstrapWindowAlignJS() + live904NameHostFunctionsJS + live904NativeToStringJS
		// process stays visible here, as in the 522 parent oracle: the shared
		// parent fixture reports unhandled rejections through process.stderr.
		// The 904 program was not observed to read process in the traced window;
		// if it ever does, the step comparison against Go (which has no process)
		// shows it immediately.
	}
	code := live904RealTimersJS + clock + head + strings.Replace(text, tail, probe, 1)
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-trace-904.js")
	if err = os.WriteFile(script, []byte(code), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "node", "--stack-size=8000", script)
	// The Go realm.s Date is UTC, and the program reads the zone name out of
	// Date.prototype.toString, so the oracle is pinned to UTC as a declared host
	// input. Without this the comparison depends on the machine.s timezone.
	command.Env = append(os.Environ(), "TZ=UTC")
	// The trace goes to a FILE, not through a pipe, and this is a measured fix
	// rather than a tidy-up.
	//
	// The async phase emits ~36 MB of JSON. Node makes a pipe stdout
	// NON-BLOCKING, so a synchronous write of that size raises EAGAIN partway
	// through and the probe falls back to console.log, which queues the whole
	// string asynchronously and never drains before the deadline. Four oracle
	// runs died that way: node sat idle holding the buffer, used ~37 s of CPU
	// across 29 minutes, and the 10-minute deadline killed it with nothing on
	// stdout. The identical script, run by hand with stdout redirected to a
	// file, finished and reported `emit_reason: "complete"` with the whole
	// 36 MB intact. A regular file is blocking, so writeSync completes.
	traceFile := filepath.Join(out, "original-trace-904.stdout.json")
	sink, err := os.OpenFile(traceFile, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	var errorOutput bytes.Buffer
	command.Stdout = sink
	command.Stderr = &errorOutput
	runErr := command.Run()
	if closeErr := sink.Close(); closeErr != nil && runErr == nil {
		return closeErr
	}
	if runErr != nil {
		return fmt.Errorf("original 904 trace: %w: %s", runErr, errorOutput.String())
	}
	result, err := os.ReadFile(traceFile)
	if err != nil {
		return err
	}
	var report struct {
		Steps           int                 `json:"steps"`
		Error           string              `json:"error"`
		Log             [][]json.RawMessage `json:"log"`
		MappingLength   int                 `json:"mapping_length"`
		MappingPermuted int                 `json:"mapping_permuted"`
		MappingChanged  bool                `json:"mapping_changed"`
	}
	if err = json.Unmarshal(result, &report); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "original-trace-904.json"), result, 0600); err != nil {
		return err
	}
	fmt.Printf("904 original trace: steps=%d error=%q mapping_permuted=%d/%d changed=%t\n",
		report.Steps, report.Error, report.MappingPermuted, report.MappingLength, report.MappingChanged)
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"source_sha256": digest(b), "script_sha256": digest([]byte(code)), "result_sha256": digest(result),
		"at_ms": atMS, "delayed_key": delayedKey, "trace_limit": limit, "scenario": scenario,
		"host_inputs": map[string]any{"TZ": "UTC", "Math.random": 0.125, "Date.now": atMS, "window": "globalThis"},
		"steps":       report.Steps, "error": report.Error,
		"mapping_length": report.MappingLength, "mapping_permuted": report.MappingPermuted,
		"mapping_changed": report.MappingChanged,
		"authority": "ORIGINAL 904 program driven by a logging copy of its own dispatch loop under Node; " +
			"no DOM, navigator, timers or network host is supplied.",
	})
}

// live904RealTimersJS captures Node's own timers, exit and synchronous write
// BEFORE any fixture installs, so the probe's idle watchdog has a clock that
// the program's virtual timer queue cannot stall.
//
// It must come first in the composed script: bootstrapTimerFixtureJS replaces
// the global setTimeout/setInterval with the declared virtual queue, and a
// watchdog scheduled on that queue would be parked by the very stall it exists
// to detect.
//
// These are module-scoped vars, not globals, for the same reason __emit is:
// the program enumerates Object.getOwnPropertyNames(window), and a helper
// global would appear in that list and change what the SDK sees.
const live904RealTimersJS = `var __realSetInterval=setInterval,__realClearInterval=clearInterval,` +
	`__realExit=(typeof process!=="undefined"&&process&&process.exit)?process.exit.bind(process):null,` +
	`__realWriteSync=(function(){try{return require("fs").writeSync}catch(e){return null}})(),` +
	// Buffer is captured here because bootstrapNodeOnlyGlobalsJS removes Node's
	// own globals from the realm the program sees, and the synchronous write
	// needs the buffer form of writeSync (see the probe's emit comment).
	`__realBuffer=(typeof Buffer==="function")?Buffer:null;
`

// live904FixtureWireJS is the host-event value wire the shared fixtures call.
// The 522 kernel harness version also names its dispatch/mapping objects; those
// are not in scope here, and host-event recording never feeds program
// semantics, so the coarse kinds are enough.
const live904FixtureWireJS = `function wire(value){
 if(value===null)return {kind:"null"};
 var kind=typeof value;
 if(kind==="number"){var b=new ArrayBuffer(8),d=new DataView(b),bits="";d.setFloat64(0,value,false);for(var j=0;j<8;j++){var h=d.getUint8(j).toString(16);bits+=h.length<2?"0"+h:h}return {kind:kind,bits:bits}}
 if(kind==="string"){var units=[];for(var j=0;j<value.length;j++)units.push(value.charCodeAt(j));return {kind:kind,units:units}}
 if(kind==="boolean")return {kind:kind,boolean:value};
 if(kind==="object"){if(value instanceof Error)return {kind:"error",name:value.name};return {kind:Array.isArray(value)?"array":"object"}}
 return {kind:kind}}
`
