package main

// First pure-Go execution of the build-904 live program. The point is not a
// complete application run: it is to establish how far the already verified Go
// live VM carries the real 904 bytecode, and to name the exact next host
// boundary instead of guessing at one. No JavaScript is evaluated here — the
// handler plans are Go — and nothing observed from a live session is replayed.
import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"math"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveProfileOverride and liveSuppressTrace are set only by the decoder
// candidate sweep in kasadavmpayload.go, and restored by it.
var (
	liveProfileOverride *vm.LiveDecoderProfile
	liveSuppressTrace   bool
	// liveRunPhases is the last runLive904Go's wall per phase: extract (decode
	// + handler deobfuscation), realm (fixture install), sync (first kernel
	// run), timers (timer queue + microtasks to the /tl send), post (artifacts).
	liveRunPhases map[string]int64
	liveProbeOnly bool
)

func runLive904Go(input, reference, out, at, scenario string, delayedKey uint16, limit int) error {
	runBegan := time.Now()
	var setupDone time.Time
	liveRunPhases = map[string]int64{}
	phase := runBegan
	mark := func(name string) {
		now := time.Now()
		liveRunPhases[name] = now.Sub(phase).Milliseconds()
		phase = now
	}
	liveRowTraceInstall()
	defer func() { vm.LiveArrayIndexWriteHook, vm.LiveJSONStringifyHook = nil, nil }()
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	when := time.Now()
	if at != "" {
		if when, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return err
		}
	}
	// liveProfileOverride lets the caller run one DERIVED candidate profile for
	// a delivery the table cannot name. The research tree is already serial, so
	// this follows liveFPSession rather than widening the signature.
	profile := vm.LiveDecoderProfile{}
	if liveProfileOverride != nil {
		profile = *liveProfileOverride
	} else if profile, err = vm.DetectLiveDecoderProfile(string(source)); err != nil {
		return err
	}
	extraction, err := vm.ExtractLiveProfileScript(string(source), when, delayedKey, profile)
	if err != nil {
		return err
	}
	mark("extract_ms")
	// LIVE_DUMP_TABLE=1 writes this delivery's decoded UTF-16 string table.
	//
	// Needed because the strings are the only place a served build names its
	// own endpoints and response fields: `-mode extract-live` cannot read a
	// delivery whose profile is DERIVED rather than tabled, so a current
	// capture had no way to be searched for a literal at all. Research only;
	// it writes a file and changes no execution.
	if os.Getenv("LIVE_DUMP_TABLE") == "1" && out != "" && extraction.Program.StringTable != nil {
		if err = os.MkdirAll(out, 0700); err != nil {
			return err
		}
		if err = os.WriteFile(filepath.Join(out, "string-table.txt"),
			[]byte(*extraction.Program.StringTable), 0600); err != nil {
			return err
		}
	}
	// Global insertion order is observable, so NaN/Infinity/undefined are left
	// configurable until the declared order has been applied, then sealed.
	r, err := vm.NewLiveCoreRealmWith(vm.LiveCoreRealmOptions{DeferGlobalValueSeal: scenario == "fingerprint"})
	if err != nil {
		return err
	}
	// The declared clock advances with the virtual timer queue, matching the
	// oracle: a callback due at +500ms runs when the clock has moved 500ms, as
	// it does in a browser. A frozen Date.now left the program waiting for time
	// that never passed. The queue is built below; the closure reads it later.
	var virtualClock *bootstrapTimerQueue
	r.Now = func() float64 {
		base := float64(when.UnixMilli())
		if virtualClock == nil {
			return base
		}
		if liveStepClockOn() {
			return math.Floor(base + virtualClock.now + liveStepOffsetMS())
		}
		return base + virtualClock.now
	}
	// Math.random: pinned by default for comparability, VARYING when
	// LIVE904_RANDOM=vary.
	//
	// The constant is declared so the prelude's 28-letter metadata key L is the
	// same on both hosts and the step comparison is meaningful (trace904.go
	// records the same pin). But a constant Math.random means every "random"
	// value the program generates is IDENTICAL, and that is a semantic
	// difference, not just a declared input: any code that mints N distinct
	// identifiers gets N copies of one. If the envelope's completion
	// bookkeeping is keyed by such an identifier, all 19 collectors would write
	// to one key and a counter would see 1 where it needs 19 — which would
	// leave `resolve` uncalled exactly as observed (remaining.md §7w.9), and
	// would do so in the Node oracle too, since it pins the same constant.
	//
	// A deterministic sequence rather than crypto randomness, so a varying run
	// is still reproducible: a 64-bit LCG seeded from the pinned constant.
	if liveFPSession != nil && os.Getenv("LIVE_VM_DETERMINISTIC") == "" {
		r.Random = mathrand.Float64
	} else if strings.TrimSpace(os.Getenv("LIVE904_RANDOM")) == "vary" {
		seed := uint64(0x2545F4914F6CDD1D)
		r.Random = func() float64 {
			seed = seed*6364136223846793005 + 1442695040888963407
			return float64(seed>>11) / float64(uint64(1)<<53)
		}
	} else {
		r.Random = func() float64 { return 0.125 }
	}
	// LIVE904_ENVELOPE=1 records what lands in each of the 19 fingerprint
	// fields; off by default so the gate is unaffected.
	envelopeObserved := installLiveEnvelopeObserver(r)
	installLiveWindowIdentity := true
	defer vm.SetObserveWrite(nil)
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	number := func(n float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(n)) }
	set := func(o vm.LiveObject, k string, v vm.LiveValue) error { return o.Set(str(k), v) }
	if err = set(r.Global, "window", vm.LiveValue{Object: r.Global}); err != nil {
		return err
	}
	// KPSDK is the page-side handle the SDK reads; the Node oracle head declares
	// the same shape so both realms expose it identically.
	kpsdk, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	// KPSDK.now = performance.now.bind(performance) in the real /fp inline
	// script, so it must return the advancing virtual-clock value, NOT a
	// constant 0. A constant made every KPSDK timing delta
	// (KPSDK.now()-KPSDK.start) zero, a degenerate value visible in the body.
	now, err := r.NativeFunction("now", 0, false, func(_ vm.LiveValue, _ []vm.LiveValue) (vm.LiveValue, error) {
		perf, e := r.Global.Get(str("performance"))
		if e != nil || perf.Object == nil {
			return number(0), nil
		}
		fn, e := perf.Object.Get(str("now"))
		if e != nil || fn.Object == nil {
			return number(0), nil
		}
		callable, ok := fn.Object.(vm.LiveCallable)
		if !ok {
			return number(0), nil
		}
		return callable.Call(perf, nil)
	})
	if err != nil {
		return err
	}
	if err = set(kpsdk, "now", vm.LiveValue{Object: now}); err != nil {
		return err
	}
	// The live /fp page sets KPSDK.now then KPSDK.start; ips.js's own JS
	// prelude then sets KPSDK.scriptStart = KPSDK.now(). Go runs no JS, so the
	// fixture stands in for the prelude, and the order is the page's then the
	// prelude's.
	if err = set(kpsdk, "start", number(0)); err != nil {
		return err
	}
	if err = set(kpsdk, "scriptStart", number(0)); err != nil {
		return err
	}
	// LIVE904_NO_KPSDK=1 omits window.KPSDK. A DIAGNOSTIC, not a fixture
	// change.
	//
	// The send path reads, at steps 375,642-375,649:
	//
	//	options.window = globalThis.window
	//	typeof options.window.KPSDK === "undefined"   -> FALSE
	//	branch on false -> pc 91892
	//	pc 91892 opcode 123 = `var r=o[0]; r(n,void 0)` -> RETURN undefined
	//
	// Opcode 123 is the RETURN helper (`X`, CLAUDE.md §4), and `pc=0 op=64` on
	// the next step is its trampoline. So the function that has just assembled
	// the /tl URL and options returns early BECAUSE KPSDK is present, and the
	// 453-element data-factory array that follows runs in the CALLER.
	//
	// This probe flips exactly one variable to test whether that guard is what
	// stops the send. It is NOT a proposed fix: a browser's /fp document DOES
	// define window.KPSDK, so simply removing it would be fabricating a realm
	// no browser has. If the probe shows the send proceeding, the real question
	// becomes WHICH window the options are meant to carry — a freshly created
	// child iframe's contentWindow has no KPSDK, and the program creates
	// several.
	if os.Getenv("LIVE904_NO_KPSDK") == "" {
		if err = set(r.Global, "KPSDK", vm.LiveValue{Object: kpsdk}); err != nil {
			return err
		}
	}
	// The 904 dispatch loop builds its realm as [s, [M, W], t, u] where s is
	// window, M is window.Promise, W is the bundled regenerator runtime, t is
	// the decoded program word array and u is the handler pool Proxy.
	regen, err := vm.InstallLiveRegenerator(r)
	if err != nil {
		return err
	}
	envArray, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 2)
	if err != nil {
		return err
	}
	if err = set(envArray, "0", vm.LiveValue{Object: r.Promise}); err != nil {
		return err
	}
	if err = set(envArray, "1", vm.LiveValue{Object: regen.Exports}); err != nil {
		return err
	}
	words, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
	if err != nil {
		return err
	}
	// The program never reads this array (identical 805,382 steps and body
	// with it empty, 2026-10-27); filling 291k elements cost ~0.8 s per run.
	// Only its length is set. LIVE_WORDS_FULL=1 restores the full build.
	if os.Getenv("LIVE_WORDS_FULL") != "1" {
		if err = words.Set(str("length"), number(float64(len(extraction.Program.Ints)))); err != nil {
			return err
		}
	} else {
		for i, w := range extraction.Program.Ints {
			if err = words.Set(str(strconv.Itoa(i)), number(float64(w))); err != nil {
				return err
			}
		}
	}
	dispatch, err := vm.NewLiveProfileDispatch(string(source), extraction,
		vm.LiveDispatchRuntime{Functions: r.Functions, ArrayPrototype: vm.LiveValue{Object: r.ArrayPrototype}}, profile)
	if err != nil {
		return err
	}
	// -scenario fingerprint installs the declared fixture stack shared with the
	// Node oracle (installLive904Fixtures), in the same order. Host events are
	// recorded, never fed back into the program.
	var fixtures *live904Fixtures
	if scenario == "fingerprint" {
		if fixtures, err = installLive904Fixtures(r); err != nil {
			return err
		}
	}
	hostCalls := &[]bootstrapHostCall{}
	var timers *bootstrapTimerQueue
	if fixtures != nil {
		hostCalls, timers = fixtures.Calls, fixtures.Timers
		virtualClock = timers
		// Installed after the fixtures, because it needs the second realm's
		// global to compare against.
		if installLiveWindowIdentity {
			installLiveWindowIdentityObserver(r, fixtures.CleanWindow)
		}
	}
	// Enumeration order of the globals is a fingerprint signal; align it to the
	// reference run before the program starts.
	var globalOrderMissing []string
	if fixtures != nil && reference != "" {
		if raw, readErr := os.ReadFile(reference); readErr == nil {
			var declared struct {
				Names []string `json:"global_own_names"`
			}
			if json.Unmarshal(raw, &declared) == nil && len(declared.Names) != 0 {
				if globalOrderMissing, err = alignLive904GlobalOrder(r, declared.Names); err != nil {
					return err
				}
				if err = r.SealGlobalValueProperties(); err != nil {
					return err
				}
				// Host objects next: the program also joins
				// Object.getOwnPropertyNames(document) and friends.
				var hosts struct {
					Names map[string][]string `json:"host_own_names"`
				}
				if json.Unmarshal(raw, &hosts) == nil {
					for _, label := range []string{"document", "navigator", "screen", "location", "performance", "crypto", "parent", "history"} {
						names := hosts.Names[label]
						if len(names) == 0 {
							continue
						}
						host, hostErr := r.Global.Get(str(label))
						if hostErr != nil || host.Object == nil {
							continue
						}
						owner, ok := host.Object.(vm.LiveOwnPropertyObject)
						if !ok {
							continue
						}
						unaligned, alignErr := alignLive904ObjectOrder(r, owner, label, names)
						if alignErr != nil {
							return alignErr
						}
						globalOrderMissing = append(globalOrderMissing, unaligned...)
					}
				}
			}
		}
	}
	metadataKey := live904MetadataKey(r)
	host := r.HandlerIO()
	scopeTokens := map[*vm.LiveScope]vm.LiveValue{}
	host.Closures = &vm.LiveClosureRuntime{MetadataKey: str(metadataKey), ScopeValue: func(s *vm.LiveScope) vm.LiveValue {
		if s == nil {
			return vm.LivePrimitive(vm.Undefined())
		}
		if v, ok := scopeTokens[s]; ok {
			return v
		}
		v := vm.LiveValue{Object: &bootstrapScopeToken{s}}
		scopeTokens[s] = v
		return v
	}, NewFunction: func(name string, length int, body func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)) (vm.LiveValue, error) {
		f, err := vm.NewLiveFunction(r.Functions, vm.LiveFunctionOptions{Name: name, Length: float64(length), Constructor: true}, body)
		return vm.LiveValue{Object: f}, err
	}}
	host.Calls = &vm.LiveCallRuntime{MetadataKey: str(metadataKey)}
	slots, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
	if err != nil {
		return err
	}
	root := &vm.LiveScope{This: vm.LiveValue{Object: r.Global}, Callee: vm.LivePrimitive(vm.Null()),
		Slots: slots, Caller: &vm.LiveControlFrame{PC: number(0)}}
	state := &vm.LiveControlState{Frame: &vm.LiveControlFrame{PC: number(1), Scope: root}}
	kernel, err := vm.NewLiveKernel(extraction.Program.Ints, vm.UTF16Units(*extraction.Program.StringTable), dispatch, host,
		[4]vm.LiveValue{{Object: r.Global}, {Object: envArray}, {Object: words}, {Object: dispatch}})
	if err != nil {
		return err
	}
	if limit <= 0 {
		limit = 200000
	}
	// 904 operand tags differ from 522; the kernel default is the 522 profile.
	kernel.Tags = profile.Tags
	kernel.Limit = uint64(limit)
	// A wrong decoder candidate can loop forever through timer callbacks,
	// each a fresh top-level run; cap the whole session too.
	kernel.TotalLimit = 3 * uint64(limit)
	liveStepKernel = kernel
	setupDone = time.Now()
	mark("realm_ms")
	defer func() { liveStepKernel = nil }()
	// V8 stacks from the live call nesting (livev8stack.go); LIVE_V8_STACK=off
	// keeps header-only stacks.
	if liveFPSession != nil && liveFPSession.ScriptURL != "" && os.Getenv("LIVE_V8_STACK") != "off" {
		if err = installLiveV8Stack(r, kernel, string(source), html.UnescapeString(liveFPSession.ScriptURL), extraction.Handlers, liveFPSession.ScriptColumnBase); err != nil {
			return err
		}
	}
	kernel.SkipOperandReads = liveSuppressTrace
	// Quiet runs only keep the last 160 steps (recentSteps), within the
	// kernel's 256-per-level recycled ring; the opcode map keeps more.
	kernel.ReuseSteps = liveSuppressTrace && os.Getenv("LIVE904_OPCODES") == ""
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	// Keep only what the report needs: a full step log of a long run would be
	// gigabytes. Opcode and source frequency is enough to see where it stops.
	// Step records are filled in after Observe returns, so keep the pointers
	// and read them once the run is over. A full log of a long run would be
	// enormous, so only the first traceCap steps are retained.
	// A requested operand window must be RECORDED to be dumpable, and the cap
	// is below the async phase where the interesting steps are: a window at
	// step 425,840 came back empty until this. Only the window raises it, so a
	// normal run keeps the small cap and its memory profile.
	traceCap := 400000
	if _, windowTo, windowSet := liveStepWindowRange(); windowSet && windowTo >= traceCap {
		traceCap = windowTo + 1
	}
	if liveSuppressTrace {
		traceCap = 0
	}
	steps := 0
	// Always retain the final instructions, even when the comparison prefix
	// reaches its cap. Async host failures used to require a full second run
	// just to discover the actual failing receiver beyond that prefix.
	var recentSteps [160]*vm.LiveKernelStep
	// Attribution for the detector checks that do NOT throw. Installed here so
	// it chains onto the envelope observer rather than replacing it, and so it
	// can read the step counter declared just above.
	detectorWitnessed := installLiveDetectorWitness(r, func() int { return steps }, hostCalls)
	// Attribution for the caught `Cannot read properties of undefined` rows.
	//
	// The /tl row diff against a real browser body shows eighteen of our rows
	// are that message, against TWO error rows in the browser's whole body.
	// go-throws-904.json could not attribute them: it reads steps whose Error
	// is set, and only eight of those exist, so these throws are raised
	// somewhere the step recorder does not see. The hook fires at the point the
	// message is built, and the ring buffer above still holds the last 160
	// steps, so the member chain the program walked is recoverable here.
	nullishAccess := []map[string]any{}
	r.NullishAccessHook = func(key, baseKind string, set bool) {
		path := []string{}
		seen := map[string]bool{}
		// Walk the ring newest-first so the nearest reads come first, which is
		// the end of the member chain.
		for back := 0; back < len(recentSteps); back++ {
			index := (steps - 1 - back) % len(recentSteps)
			if index < 0 {
				index += len(recentSteps)
			}
			step := recentSteps[index]
			if step == nil {
				continue
			}
			for _, read := range step.Reads {
				if read.Value.Object != nil || read.Value.Symbol != nil ||
					read.Value.Primitive.Kind != vm.KindString {
					continue
				}
				text := read.Value.Primitive.Str
				if len(text) > 48 || text == "" || seen[text] {
					continue
				}
				seen[text] = true
				path = append(path, text)
			}
			if len(path) >= 24 {
				break
			}
		}
		// The de-duplicated bag above shows WHICH names are involved but not
		// their order, which left four accesses with key "prototype"
		// unattributable: the receiver is some constructor, and a bag cannot
		// say which. This second view keeps the last few steps in PROGRAM
		// order, with duplicates, which is what shows the member chain.
		ordered := []string{}
		for back := 7; back >= 0; back-- {
			index := (steps - 1 - back) % len(recentSteps)
			if index < 0 {
				index += len(recentSteps)
			}
			step := recentSteps[index]
			if step == nil {
				continue
			}
			for _, read := range step.Reads {
				if read.Value.Object != nil || read.Value.Symbol != nil ||
					read.Value.Primitive.Kind != vm.KindString {
					continue
				}
				if text := read.Value.Primitive.Str; text != "" && len(text) <= 48 {
					ordered = append(ordered, text)
				}
			}
		}
		nullishAccess = append(nullishAccess, map[string]any{
			"step": steps, "key": key, "base": baseKind, "set": set,
			"nearby_strings": path, "ordered_reads": ordered})
	}
	opcodeUse := map[string]int{}
	sourceUse := map[string]int{}
	recorded := []*vm.LiveKernelStep{}
	lastMeta := 0
	metaSteps := [][]any{}
	var opcodeRuntime *liveOpcodeRuntimeMap
	xhrResponsePhase := false
	xhrResponseSteps := []*vm.LiveKernelStep{}
	xhrResponseStepCount := 0
	if os.Getenv("LIVE904_OPCODES") != "" {
		opcodeRuntime = newLiveOpcodeRuntimeMap(extraction.Handlers)
	}
	kernel.Observe = func(step *vm.LiveKernelStep) {
		if xhrResponsePhase {
			xhrResponseStepCount++
			if len(xhrResponseSteps) < 500000 {
				xhrResponseSteps = append(xhrResponseSteps, step)
			}
		}
		opcodeRuntime.begin(step, steps)
		if liveSuppressTrace {
			steps++
			liveCurrentStep = steps - 1
			recentSteps[(steps-1)%len(recentSteps)] = step
			return
		}
		// The ring is kept on BOTH paths. It used to be filled only on the
		// suppressed path, so the nullish-access attribution came back with an
		// empty chain in exactly the full-trace run where the operand reads are
		// actually populated.
		recentSteps[steps%len(recentSteps)] = step
		// Observe runs at step start, so a nullish metadata read that happened
		// during the previous step is attributed to it here.
		if n := len(vm.LiveNullishMetadataSites); n != lastMeta {
			// With the member chain, not just the Go call site. These are calls
			// on an UNDEFINED target, the VM catches the TypeError, and a
			// collector whose resolve never runs leaves its wrapper promise
			// pending forever — which is how a 800ms race falls to its timeout.
			// The Go file:line says where we noticed; the operands say what the
			// program was reaching for.
			from := len(recorded) - livePromiseCreationWindow
			if from < 0 {
				from = 0
			}
			path := []string{}
			for _, step := range recorded[from:] {
				for _, read := range step.Reads {
					if read.Value.Object != nil || read.Value.Symbol != nil ||
						read.Value.Primitive.Kind != vm.KindString {
						continue
					}
					if text := read.Value.Primitive.Str; len(text) > 0 && len(text) <= 40 {
						path = append(path, text)
					}
				}
			}
			chain := strings.Join(path, " ")
			if len(chain) > 260 {
				chain = chain[len(chain)-260:]
			}
			metaSteps = append(metaSteps, []any{steps - 1, vm.LiveNullishMetadataSites[n-1], chain})
			lastMeta = n
		}
		steps++
		liveCurrentStep = steps - 1
		recentSteps[(steps-1)%len(recentSteps)] = step
		if len(recorded) < traceCap {
			recorded = append(recorded, step)
		}
	}
	// Promise-queue trace, for localising a scheduling difference against the
	// original engine: the step log cannot show it, because the regenerator and
	// the promise machinery are host code on both sides. Off unless asked for.
	// Generator-resume trace (LIVE904_GENERATORS), for the one question
	// elimination left standing: the envelope generator is suspended and
	// nothing resumes it, and from outside "the program never asked for the
	// next turn" is indistinguishable from "our port lost the request".
	// See remaining.md §7t.6.
	if os.Getenv("LIVE904_GENERATORS") != "" {
		vm.ResetLiveRegeneratorResumeLog()
		vm.LiveRegeneratorTrace = true
		defer func() { vm.LiveRegeneratorTrace = false }()
	}
	createdPromises := []*vm.LivePromise{}
	// Realm tag per promise, so a pending promise can be attributed to the PAGE
	// realm or the SECOND (iframe) realm.
	//
	// This exists because every attempt to localize the live build's
	// never-resolving await has had to guess which realm it belonged to, and
	// cross-build or cross-realm guesses have been wrong repeatedly
	// (remaining.md §11.28f, §11.28g). A promise's PROTOTYPE identifies its
	// realm unambiguously: a promise built by this realm inherits from
	// r.PromisePrototype, and one built by the clean realm does not. No
	// clean-realm handle is needed, and nothing is inferred.
	promiseRealm := map[*vm.LivePromise]string{}
	if os.Getenv("LIVE904_FORCE_PARKED") != "" || os.Getenv("LIVE904_PROMISES") != "" {
		vm.LiveObservePromiseCreate = func(p *vm.LivePromise) {
			createdPromises = append(createdPromises, p)
			tag := "second"
			if proto, err := p.GetPrototypeOf(); err == nil &&
				proto.Object == vm.LiveObject(r.PromisePrototype) {
				tag = "page"
			}
			promiseRealm[p] = tag
		}
	}
	defer func() { vm.LiveObservePromiseCreate = nil }()
	promiseLog := [][]any{}
	if os.Getenv("LIVE904_PROMISES") != "" {
		r.ObservePromise = func(event string) {
			promiseLog = append(promiseLog, []any{steps, event})
			// For a promise CREATION, also keep the string operands the program
			// read just before it, exactly as live904Throws does for a throw.
			// 20 promises are created and never settle, 9 of them with pending
			// `then` registrations, and an id plus a step number does not say
			// WHICH collector made one. The member chain does.
			if !strings.HasPrefix(event, "new:") {
				return
			}
			from := len(recorded) - livePromiseCreationWindow
			if from < 0 {
				from = 0
			}
			path := []string{}
			for _, step := range recorded[from:] {
				for _, read := range step.Reads {
					if read.Value.Object != nil || read.Value.Symbol != nil ||
						read.Value.Primitive.Kind != vm.KindString {
						continue
					}
					if text := read.Value.Primitive.Str; len(text) > 0 && len(text) <= 40 {
						path = append(path, text)
					}
				}
			}
			promiseLog = append(promiseLog, []any{steps,
				"path:" + event[len("new:"):] + ":" + strings.Join(path, " ")})
		}
	}
	// Witness the /tl key material. The run reaches it (last cipher step
	// 448,256) even though it never reaches the body encryption, so the
	// material an offline body would be encrypted with is observable here.
	var tlMaterials [][]byte
	var tlMaterialTexts []string
	var tlPlaintexts []string
	recordMaterial := func(text string, material []byte) {
		if strings.HasPrefix(text, "plaintext:") {
			tlPlaintexts = append(tlPlaintexts, strings.TrimPrefix(text, "plaintext:"))
			return
		}
		tlMaterials = append(tlMaterials, material)
		tlMaterialTexts = append(tlMaterialTexts, text)
	}
	if err = installLiveTLMaterialWitness(r, recordMaterial); err != nil {
		return err
	}
	if fixtures != nil && fixtures.CleanWindow.Object != nil {
		jsonValue, jsonErr := fixtures.CleanWindow.Object.Get(str("JSON"))
		if jsonErr != nil {
			return jsonErr
		}
		if object, ok := jsonValue.Object.(vm.LiveOwnPropertyObject); ok && jsonValue.Object != r.JSON {
			if err = installLiveTLJSONWitness(r, object, recordMaterial); err != nil {
				return err
			}
		}
	}
	// Realm self-check before the run: the step comparison showed Symbol.iterator
	// reading as undefined inside the program, so record what the realm actually
	// holds at entry to separate a setup fault from a run-time overwrite.
	var symbolBefore, iteratorBefore vm.LiveValue
	if symbol, e := r.Global.Get(str("Symbol")); e == nil {
		symbolBefore = symbol
		if symbol.Object != nil {
			if it, e := symbol.Object.Get(str("iterator")); e == nil {
				iteratorBefore = it
			}
		}
	}
	// The 904 program counts "for (var k in window)", so the enumerable global
	// set is itself a fingerprint signal and has to match the oracle.
	goEnumerableGlobals := []string{}
	goOwnGlobalNames := []string{}
	if keys, keyErr := r.Global.OrdinaryOwnKeys(); keyErr == nil {
		for _, key := range keys {
			if key.Symbol != nil {
				continue
			}
			goOwnGlobalNames = append(goOwnGlobalNames, key.Primitive.Str)
			if _, enumerable, e := r.Global.OrdinaryOwnEnumerable(key); e == nil && enumerable {
				goEnumerableGlobals = append(goEnumerableGlobals, key.Primitive.Str)
			}
		}
	}
	runErr := kernel.Run(state)
	mark("sync_ms")
	var iteratorAfter vm.LiveValue
	if symbol, e := r.Global.Get(str("Symbol")); e == nil && symbol.Object != nil {
		if it, e := symbol.Object.Get(str("iterator")); e == nil {
			iteratorAfter = it
		}
	}
	describe := func(v vm.LiveValue) any {
		if v.Object != nil {
			return "object"
		}
		if v.Symbol != nil {
			return "symbol"
		}
		switch v.Primitive.Kind {
		case vm.KindNumber:
			// JSON has no NaN or Infinity; keep them distinguishable instead.
			if math.IsNaN(v.Primitive.Num) {
				return fmt.Sprintf("nan:%016x", math.Float64bits(v.Primitive.Num))
			}
			if math.IsInf(v.Primitive.Num, 0) {
				return fmt.Sprintf("inf:%v", v.Primitive.Num > 0)
			}
			return v.Primitive.Num
		case vm.KindString:
			// Long strings are summarised identically on both sides so traces stay
			// comparable without carrying whole fingerprint payloads.
			units := vm.UTF16Units(v.Primitive.Str)
			if len(units) > 120 {
				return fmt.Sprintf("str:%d:%s", len(units), vm.UTF16String(units[:60]))
			}
			return v.Primitive.Str
		case vm.KindBoolean:
			return v.Primitive.Bool
		case vm.KindNull:
			return nil
		}
		return "undefined"
	}
	// detail names what an operand object actually is. The comparison log must
	// stay in the original.s wire shape, so this richer view is only used in the
	// divergence window.
	detail := func(v vm.LiveValue) string {
		if v.Object == nil {
			return ""
		}
		switch v.Object {
		case r.Global:
			return "global"
		case vm.LiveObject(dispatch):
			return "dispatch"
		case vm.LiveObject(dispatch.Mapping):
			return "dispatch-mapping"
		case vm.LiveObject(words):
			return "program-words"
		}
		if source, ok := v.Object.(interface{ FunctionSource() string }); ok {
			text := source.FunctionSource()
			if len(text) > 90 {
				text = text[:90]
			}
			// Own names matter for a function too: the VM's apply fast path
			// turns on the closure metadata key being an own property, so a
			// divergence there is only readable with the names listed.
			names := []string{}
			if owner, ok := v.Object.(interface {
				OrdinaryOwnKeys() ([]vm.LiveValue, error)
			}); ok {
				if keys, keyErr := owner.OrdinaryOwnKeys(); keyErr == nil {
					for _, key := range keys {
						if key.Symbol != nil {
							names = append(names, "@@symbol")
							continue
						}
						name := key.Primitive.Str
						if len(name) > 12 {
							name = name[:6] + "…" + fmt.Sprint(len(name))
						}
						names = append(names, name)
					}
				}
			}
			entry := ""
			if owner, ok := v.Object.(vm.LiveOwnPropertyObject); ok {
				if property, found, e := owner.OwnProperty(str(metadataKey)); e == nil && found && !property.Accessor && property.Value.Object != nil {
					if pc, e := property.Value.Object.Get(str("X")); e == nil {
						entry = fmt.Sprintf(" entry=%v", describe(pc))
					}
				}
			}
			return "function:" + text + "{" + strings.Join(names, ",") + "}" + entry
		}
		if _, ok := v.Object.(vm.LiveCallable); ok {
			return "callable" + liveOwnDataSummary(v.Object, describe)
		}
		if _, ok := v.Object.(*vm.LiveArray); ok {
			return "array"
		}
		if _, ok := v.Object.(*vm.LiveErrorObject); ok {
			return "error"
		}
		return fmt.Sprintf("object:%T", v.Object) + liveOwnDataSummary(v.Object, describe)
	}
	errorWire := func(err error) string {
		if err == nil {
			return ""
		}
		var thrown *vm.LiveThrown
		if !errors.As(err, &thrown) {
			return "go-error:" + err.Error()
		}
		if thrown.Value.Object != nil {
			if name, e := thrown.Value.Object.Get(str("name")); e == nil {
				message, _ := thrown.Value.Object.Get(str("message"))
				return "throw:" + fmt.Sprint(describe(name)) + ":" + fmt.Sprint(describe(message))
			}
			return "throw:object"
		}
		return "throw:" + fmt.Sprint(describe(thrown.Value))
	}
	// The synchronous sweep only SCHEDULES the real request: the SDK assembles
	// and sends the /tl body from timer callbacks, and the sweep ends with
	// timers still pending. Drive the declared virtual-time queue, which mirrors
	// the Node oracle's driveTimers one callback at a time with every promise
	// job drained in between, so the async continuation executes here too and
	// its steps land in the same log for the step comparison. Nothing is
	// replayed and no JavaScript is evaluated: the callbacks are the program's
	// own closures running on the Go kernel.
	timersFired, timersPending := 0, 0
	var timerErr error
	if timers != nil && !(liveProbeOnly && runErr != nil) {
		timers.Steps = func() int { return steps }
		// A quiet (solve) run is done once the /tl body has left: what follows
		// is two intervals spinning to the 60,000-fire cap (~120k steps, 15%
		// of the run) and never touches the captured request. Research runs,
		// a response replay and LIVE_VM_RUN_AFTER_TL=1 keep the full tail.
		if liveSuppressTrace && liveOfflineXHRResponse == nil && os.Getenv("LIVE_VM_RUN_AFTER_TL") == "" {
			timers.Stop = func() bool {
				for _, request := range liveCapturedXHRs {
					if request.Method == "POST" && strings.HasSuffix(strings.SplitN(request.URL, "?", 2)[0], "/tl") {
						return true
					}
				}
				return false
			}
			defer func() { timers.Stop = nil }()
		}
		timersFired, timerErr = timers.Run(r, live904TimerLimit, fixtures.Record, errorWire)
		timersPending = len(timers.entries)
	}
	xhrResponseReplay := []map[string]any{}
	if saved := liveOfflineXHRResponse; saved != nil && !liveProbeOnly && runErr == nil && timerErr == nil {
		documentURL := ""
		if liveFPSession != nil {
			documentURL = liveFPSession.PageURL
		}
		for _, request := range liveCapturedXHRs {
			if request.Method != "POST" || !liveSavedXHRMatches(saved.URL, request.URL, documentURL) {
				continue
			}
			before := steps
			quiet := kernel.SkipOperandReads
			kernel.SkipOperandReads = false
			xhrResponsePhase = true
			replyErr := request.Complete(saved.Status, saved.Headers, saved.Body)
			if replyErr == nil {
				replyErr = r.DrainMicrotasks(200000)
			}
			if replyErr == nil && timers != nil {
				extra, e := timers.Run(r, live904TimerLimit, fixtures.Record, errorWire)
				timersFired += extra
				timersPending = len(timers.entries)
				replyErr = e
			}
			xhrResponsePhase = false
			kernel.SkipOperandReads = quiet
			xhrResponseReplay = append(xhrResponseReplay, map[string]any{"status": saved.Status, "body_bytes": len(saved.Body), "steps_before": before, "steps_after": steps, "error": errorWireOrEmpty(replyErr, errorWire), "surface": liveXHRResponseSurface(request)})
			if replyErr != nil {
				timerErr = replyErr
				break
			}
		}
		if len(xhrResponseReplay) != 1 {
			return fmt.Errorf("offline response replay matched %d XHRs, want one", len(xhrResponseReplay))
		}
	}
	// DIAGNOSTIC: with LIVE904_FORCE_PARKED=1, force every promise the program
	// is blocked on (pending WITH reactions) and keep draining, to see whether
	// the parked promise is the only thing between the finished collector and
	// the /tl send. Off by default; never on the header-emission path.
	forcedParked := []map[string]any{}
	if os.Getenv("LIVE904_FORCE_PARKED") != "" {
		var forceErr error
		forcedParked, forceErr = liveForceParkedPromises(r, createdPromises, func() error {
			if e := r.DrainMicrotasks(200000); e != nil {
				return e
			}
			if timers != nil {
				extra, e := timers.Run(r, live904TimerLimit, fixtures.Record, errorWire)
				timersFired += extra
				timersPending = len(timers.entries)
				return e
			}
			return nil
		})
		if forceErr != nil && timerErr == nil {
			timerErr = forceErr
		}
	}
	// Jobs still queued after the loop would mean the drain stopped early; jobs
	// at zero with the program unfinished means a promise was never settled.
	// The two faults need different fixes, so report which one it is.
	mark("timers_ms")
	defer mark("post_ms")
	pendingJobs := len(r.PromiseJobs)
	if !(liveProbeOnly && runErr != nil) {
		if drainErr := r.DrainMicrotasks(200000); drainErr != nil && timerErr == nil {
			timerErr = drainErr
		}
	}
	// Candidate probes need execution outcomes, not hundreds of megabytes of
	// diagnostic serialization. Keep a complete payload witness when a run
	// actually sends /tl; otherwise write only the bounded probe outcome.
	if liveSuppressTrace {
		hasTL := false
		for _, request := range liveCapturedXHRs {
			hasTL = hasTL || strings.HasSuffix(request.URL, "/tl")
		}
		if !hasTL {
			return writeJSON(filepath.Join(out, "run904-go.json"), map[string]any{
				"steps": steps, "error": errorWire(runErr),
				"timer_error":    errorWireOrEmpty(timerErr, errorWire),
				"sync_completed": runErr == nil,
			})
		}
	}
	// The program installs its own opcode permutation; report how much of the
	// mapping array it changed away from the identity it starts with.
	if opcodeRuntime != nil {
		if err = liveDiagJSON(filepath.Join(out, "runtime-opcodes.json"), opcodeRuntime.report()); err != nil {
			return err
		}
	}
	permuted, mappingLen := 0, 0
	dispatchMapping := []any{}
	if length, _, e := dispatch.Mapping.OwnProperty(str("length")); e == nil {
		mappingLen = int(length.Value.Primitive.Num)
		for i := 0; i < mappingLen; i++ {
			v, e := dispatch.Mapping.Get(str(strconv.Itoa(i)))
			if e != nil {
				break
			}
			dispatchMapping = append(dispatchMapping, describe(v))
			if v.Object != nil || v.Primitive.Kind != vm.KindNumber || v.Primitive.Num != float64(i) {
				permuted++
			}
		}
	}
	top := func(m map[string]int, n int) []any {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(a, b int) bool {
			if m[keys[a]] != m[keys[b]] {
				return m[keys[a]] > m[keys[b]]
			}
			return keys[a] < keys[b]
		})
		if len(keys) > n {
			keys = keys[:n]
		}
		out := []any{}
		for _, k := range keys {
			out = append(out, map[string]any{"key": k, "count": m[k]})
		}
		return out
	}
	// Build the (pc, opcode, source-prefix) log in the same shape the ORIGINAL
	// logging dispatch loop emits, so the two can be compared entry by entry.
	goLog := [][]any{}
	for _, step := range recorded {
		source := step.Source
		if len(source) > 60 {
			source = source[:60]
		}
		opcodeUse[fmt.Sprint(describe(step.Opcode))]++
		sourceUse[source]++
		reads := []any{}
		for _, read := range step.Reads {
			reads = append(reads, []any{read.Kind, describe(read.Value)})
		}
		threw := any(nil)
		if step.Error != nil {
			threw = thrownWire(step.Error)
		}
		goLog = append(goLog, []any{describe(step.PC), describe(step.Opcode), source, reads, threw})
	}
	var lastPC, lastOpcode vm.LiveValue
	lastSource := ""
	if steps > 0 {
		last := recentSteps[(steps-1)%len(recentSteps)]
		lastPC, lastOpcode, lastSource = last.PC, last.Opcode, last.Source
	}
	executionTail := []any{}
	for index := max(0, steps-len(recentSteps)); index < steps; index++ {
		step := recentSteps[index%len(recentSteps)]
		reads := []any{}
		for _, read := range step.Reads {
			reads = append(reads, map[string]any{"kind": read.Kind,
				"value": describe(read.Value), "detail": detail(read.Value)})
		}
		executionTail = append(executionTail, map[string]any{"step": index,
			"pc": describe(step.PC), "opcode": describe(step.Opcode),
			"source": step.Source, "reads": reads, "error": errorWire(step.Error)})
	}
	if liveSuppressTrace {
		// A candidate sweep runs the program dozens of times; retaining a
		// 400,000-step trace for each would write gigabytes for runs that are
		// thrown away.
		goLog = nil
	}
	if err = liveDiagJSON(filepath.Join(out, "go-trace-904.json"), map[string]any{"steps": steps, "log": goLog}); err != nil {
		return err
	}
	// A window of fully detailed steps, with every operand read and its value,
	// so a divergence against the original trace can be localised to a value.
	tailFrom := len(recorded) - 160
	if tailFrom < 0 {
		tailFrom = 0
	}
	tail := []any{}
	for index := tailFrom; index < len(recorded); index++ {
		step := recorded[index]
		reads := []any{}
		for _, read := range step.Reads {
			reads = append(reads, map[string]any{"kind": read.Kind, "pc": describe(read.PC),
				"end": describe(read.End), "value": describe(read.Value), "threw": read.Error != nil})
		}
		tail = append(tail, map[string]any{"sequence": index, "pc": describe(step.PC),
			"opcode": describe(step.Opcode), "source": step.Source, "reads": reads,
			"next_pc": describe(step.NextPC)})
	}
	if err = liveDiagJSON(filepath.Join(out, "go-tail-904.json"), map[string]any{"from": tailFrom, "steps": tail}); err != nil {
		return err
	}
	// Every failing fingerprint field is a caught throw; attribute each one to
	// the member chain the program actually walked.
	if err = liveDiagJSON(filepath.Join(out, "go-throws-904.json"),
		live904Throws(recorded, thrownWire)); err != nil {
		return err
	}
	if err = liveDiagJSON(filepath.Join(out, "go-nullish-904.json"), map[string]any{
		"limitation": "nearby_strings are the string operands read in the 160 steps before the " +
			"throw, newest first and de-duplicated; they are evidence of the member chain, " +
			"not a parsed expression.",
		"count": len(nullishAccess), "accesses": nullishAccess}); err != nil {
		return err
	}
	if len(promiseLog) > 0 {
		if err = liveDiagJSON(filepath.Join(out, "go-promises-904.json"),
			map[string]any{"events": len(promiseLog), "log": promiseLog}); err != nil {
			return err
		}
	}
	if regions := live904Regions(recorded); regions != nil {
		if err = liveDiagJSON(filepath.Join(out, "go-regions-904.json"), regions); err != nil {
			return err
		}
	}
	// Full request bodies go to their own file: the error report the SDK sends is
	// XOR+base64 and naming the failing host boundary is the point of it.
	requests := []any{}
	for index, call := range *hostCalls {
		if call.API != "xhr.open" && call.API != "xhr.send" && call.API != "xhr.setRequestHeader" {
			continue
		}
		args := []any{}
		for _, a := range call.Args {
			if a.Object == nil && a.Symbol == nil && a.Primitive.Kind == vm.KindString {
				args = append(args, a.Primitive.Str)
				continue
			}
			args = append(args, describe(a))
		}
		requests = append(requests, map[string]any{"sequence": index, "api": call.API, "args": args})
	}
	if err = liveDiagJSON(filepath.Join(out, "go-requests-904.json"), requests); err != nil {
		return err
	}
	binaryRequests := []map[string]any{}
	var tlSessionRoots []liveTLRootLiteral
	for index, plaintext := range tlPlaintexts {
		if err = os.WriteFile(filepath.Join(out, fmt.Sprintf("tl-plaintext-%d.json", index)), []byte(plaintext), 0600); err != nil {
			return err
		}
		if tlSessionRoots, err = liveTLRootLiterals([]byte(plaintext), extraction.Program, profile.Tags.String); err != nil {
			return err
		}
	}
	for index, request := range liveCapturedXHRs {
		if !strings.HasSuffix(request.URL, "/tl") {
			continue
		}
		filename := fmt.Sprintf("tl-body-%d.bin", index)
		if err = os.WriteFile(filepath.Join(out, filename), request.Body, 0600); err != nil {
			return err
		}
		prefix := request.Body
		if len(prefix) > 10 {
			prefix = prefix[:10]
		}
		binaryRequests = append(binaryRequests, map[string]any{"method": request.Method, "url": request.URL, "headers": request.Headers, "body_file": filename, "body_bytes": len(request.Body), "body_sha256": digest(request.Body), "prefix_hex": fmt.Sprintf("%x", prefix)})
		binaryRequests[len(binaryRequests)-1]["xhr_at_send"] = request.AtSend
		binaryRequests[len(binaryRequests)-1]["xhr_after_timers"] = liveXHRResponseSurface(request)
	}
	if err = writeJSON(filepath.Join(out, "tl-requests.json"), binaryRequests); err != nil {
		return err
	}
	if liveEphemeral && liveSuppressTrace {
		fmt.Printf("904 Go run: steps=%d error=%q ephemeral\n", steps, errorWire(runErr))
		return writeJSON(filepath.Join(out, "run904-go.json"), map[string]any{
			"steps": steps, "error": errorWire(runErr),
			"timer_error":    errorWireOrEmpty(timerErr, errorWire),
			"sync_completed": runErr == nil,
		})
	}
	hostEvents := []any{}
	for _, call := range *hostCalls {
		args := []any{}
		for _, a := range call.Args {
			args = append(args, describe(a))
		}
		hostEvents = append(hostEvents, map[string]any{"api": call.API, "args": args})
	}
	report := map[string]any{
		"xhr_response_replay":         xhrResponseReplay,
		"xhr_response_trace":          liveXHRResponseTrace(xhrResponseSteps, describe, detail),
		"xhr_response_steps_retained": len(xhrResponseSteps),
		"xhr_response_key_reads":      liveXHRResponseReadSummary(xhrResponseSteps),
		"xhr_response_steps":          xhrResponseStepCount,
		"scenario":                    scenario, "host_events": hostEvents,
		"pending_timers": timersPending, "timers_fired": timersFired, "pending_jobs": pendingJobs,
		"timer_error":                 errorWireOrEmpty(timerErr, errorWire),
		"global_enumerable_keys":      goEnumerableGlobals,
		"global_own_names":            goOwnGlobalNames,
		"global_order_unaligned":      globalOrderMissing,
		"nullish_metadata_sites":      liveNullishMetadataSummary(),
		"declared_proto_stubs":        browserProtoStubReport(),
		"unrecognised_worker_sources": liveUnrecognisedWorkerSources,
		"audio_sources":               liveAudioSources,
		"digest_input_lengths":        liveDigestInputLengths(),
		"canvas_ops":                  liveCanvasOpSummary(),
		"canvas_unmeasured_reads":     liveCanvasUnmeasured,
		"envelope_observed":           envelopeObserved,
		"envelope":                    liveEnvelopeReport(),
		"step_window":                 liveStepWindowDump(recorded, describe, detail),
		"execution_tail":              executionTail,
		"step_find":                   liveStepFind(recorded, describe),
		// Only present when LIVE904_GENERATORS is set; a nil slice renders as
		// null so a normal run says nothing rather than saying zero.
		"generator_resumes":       vm.LiveRegeneratorResumeLog(),
		"detector_witnessed":      detectorWitnessed,
		"detector_checks":         liveDetectorWitnessReport(),
		"iframe_enumerable_align": liveIframeEnumerableAlign,
		"fetch":                   liveFetchReport(),
		"page_enumerable_align":   fixtures.EnumerableAlign,
		"window_identity":         liveWindowIdentityReport(),
		"geometry_probes":         liveGeometryReport(),
		"geometry_probe_list":     liveGeometryProbeList(),
		"window_surface":          fixtures.WindowSurface,
		"window_align":            fixtures.WindowAlign,
		"event_listeners":         liveListenerReport(fixtures),
		"nullish_metadata_steps":  metaSteps,
		"tl_key_material":         liveTLMaterialReport(tlMaterials, tlMaterialTexts),
		"row_trace":               liveRowTraceReport(),
		"setup_ms":                setupDone.Sub(runBegan).Milliseconds(),
		"run_ms":                  time.Since(setupDone).Milliseconds(),
		"tl_session_roots":        tlSessionRoots,
		"tl_requests":             binaryRequests,
		"promise_realms":          livePromiseRealmReport(promiseRealm),
		"media_unmeasured":        liveMediaUnmeasuredReport(),
		"math_check":              liveMathCheck(r, fixtures.CleanWindow),
		"forced_parked":           forcedParked,
		"second_realm":            fixtures.Realm,
		"realm_check": map[string]any{
			"Symbol":                           detail(symbolBefore),
			"Symbol.iterator_before":           describe(iteratorBefore),
			"Symbol.iterator_is_symbol_before": iteratorBefore.Symbol != nil,
			"Symbol.iterator_is_symbol_after":  iteratorAfter.Symbol != nil,
		},
		"source": input, "source_sha256": digest(source),
		"build": profile.Build,
		"at_ms": when.UnixMilli(), "delayed_key": delayedKey, "bucket": extraction.Bucket,
		"program_words": len(extraction.Program.Ints), "handlers": len(extraction.Handlers),
		"step_limit": limit, "steps": steps,
		"error": errorWire(runErr), "final_pc": describe(lastPC),
		"sync_completed": runErr == nil,
		"last_opcode":    describe(lastOpcode), "last_handler_source": lastSource,
		"dispatch_mapping_length": mappingLen, "dispatch_mapping_permuted_entries": permuted,
		"dispatch_mapping": dispatchMapping,
		"opcode_frequency": top(opcodeUse, 20), "handler_frequency": top(sourceUse, 20),
		"limitation": "Pure-Go VM execution on declared browser fixtures. Payload generation " +
			"and local cipher consistency do not establish live server acceptance.",
	}
	if reference != "" {
		match, total, difference, err := compareLive904Trace(reference, goLog)
		if err != nil {
			return err
		}
		report["original_trace"] = reference
		report["original_steps"] = total
		report["identical_steps"] = match
		report["full_match"] = difference == nil && match == total && total == len(goLog)
		if difference != nil {
			report["first_difference"] = difference
			if raw, readErr := os.ReadFile(reference); readErr == nil {
				var trace struct {
					Log [][]json.RawMessage `json:"log"`
				}
				if json.Unmarshal(raw, &trace) == nil {
					for key, value := range live904Diagnosis(trace.Log, goLog) {
						report[key] = value
					}
				}
			}
			// Dump a Go window centred on the divergence so the differing value
			// can be read without rerunning.
			if sequence, ok := difference["sequence"].(int); ok {
				from, to := sequence-12, sequence+60
				if from < 0 {
					from = 0
				}
				if to > len(recorded) {
					to = len(recorded)
				}
				window := []any{}
				for index := from; index < to; index++ {
					step := recorded[index]
					reads := []any{}
					for _, read := range step.Reads {
						reads = append(reads, map[string]any{"kind": read.Kind,
							"pc": describe(read.PC), "end": describe(read.End),
							"value": describe(read.Value), "detail": detail(read.Value)})
					}
					window = append(window, map[string]any{"sequence": index, "pc": describe(step.PC),
						"opcode": describe(step.Opcode), "source": step.Source, "reads": reads,
						"next_pc": describe(step.NextPC)})
				}
				if err = writeJSON(filepath.Join(out, "go-divergence-904.json"),
					map[string]any{"from": from, "to": to, "difference": difference, "steps": window}); err != nil {
					return err
				}
			}
		}
		fmt.Printf("904 Go vs original: go=%d original=%d identical=%d full_match=%t\n",
			len(goLog), total, match, report["full_match"])
		if difference != nil {
			fmt.Printf("  first difference: %v\n", difference["reason"])
		}
	}
	// LIVE_FP_AUDIT: after the run, so the probes cannot disturb it.
	if path := os.Getenv("LIVE_FP_AUDIT"); path != "" {
		if audit, aerr := liveFPAudit(r, path); aerr == nil {
			report["fp_audit"] = audit
		}
	}
	// LIVE_DUMP_IFRAME_KEYS=1: the iframe window's own names, to diff with
	// Chrome's Object.getOwnPropertyNames(iframe.contentWindow).
	if os.Getenv("LIVE_DUMP_IFRAME_KEYS") != "" && fixtures != nil && fixtures.CleanWindow.Object != nil {
		if owner, ok := fixtures.CleanWindow.Object.(interface {
			OrdinaryOwnKeys() ([]vm.LiveValue, error)
		}); ok {
			if keys, kerr := owner.OrdinaryOwnKeys(); kerr == nil {
				names := []string{}
				for _, k := range keys {
					if k.Object == nil && k.Symbol == nil {
						names = append(names, k.Primitive.Str)
					}
				}
				report["iframe_own_names"] = names
			}
		}
		if keys, kerr := r.Global.OrdinaryOwnKeys(); kerr == nil {
			names := []string{}
			for _, k := range keys {
				if k.Object == nil && k.Symbol == nil {
					names = append(names, k.Primitive.Str)
				}
			}
			report["page_own_names"] = names
		}
	}
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	fmt.Printf("904 Go run: steps=%d error=%q final_pc=%v permuted=%d/%d\n",
		steps, report["error"], report["final_pc"], permuted, mappingLen)
	if err = os.WriteFile(filepath.Join(out, "run904-go.json"), append(b, '\n'), 0600); err != nil {
		return err
	}
	if reference != "" && report["full_match"] != true {
		return fmt.Errorf("pure-Go 904 run differs from the original trace: %v", report["first_difference"])
	}
	return nil
}

// thrownWire renders a thrown value the way the original trace renders it with
// String(e), so the two step logs compare their abrupt completions as well as
// their operand values.
func thrownWire(err error) string {
	var thrown *vm.LiveThrown
	if !errors.As(err, &thrown) {
		return "go-error:" + err.Error()
	}
	if thrown.Value.Object != nil {
		name, nameErr := thrown.Value.Object.Get(vm.LivePrimitive(vm.String("name")))
		message, messageErr := thrown.Value.Object.Get(vm.LivePrimitive(vm.String("message")))
		if nameErr == nil && messageErr == nil &&
			name.Primitive.Kind == vm.KindString && message.Primitive.Kind == vm.KindString {
			if message.Primitive.Str == "" {
				return name.Primitive.Str
			}
			return name.Primitive.Str + ": " + message.Primitive.Str
		}
		return "object"
	}
	if thrown.Value.Symbol != nil {
		return "symbol"
	}
	if thrown.Value.Primitive.Kind == vm.KindString {
		return thrown.Value.Primitive.Str
	}
	return thrown.Value.Primitive.Source()
}

// compareLive904Trace compares the Go step log with the ORIGINAL trace entry by
// entry: program counter, dispatched opcode, every operand read with its wire
// value, and the thrown value. It returns the length of the identical prefix.
// live904Diagnosis sharpens a prefix mismatch: a step whose handler is still
// running has fewer reads than the original, which hides the real cause. These
// two scans find the first read whose VALUE differs element-wise and the first
// step whose thrown value differs.
func live904Diagnosis(trace [][]json.RawMessage, goLog [][]any) map[string]any {
	out := map[string]any{}
	canonical := func(v any) string {
		var buffer bytes.Buffer
		encoder := json.NewEncoder(&buffer)
		encoder.SetEscapeHTML(false)
		if encoder.Encode(v) != nil {
			return ""
		}
		return strings.TrimRight(buffer.String(), "\n")
	}
	for index, original := range trace {
		if index >= len(goLog) || len(original) < 5 {
			break
		}
		mine := goLog[index]
		var theirReads []json.RawMessage
		if json.Unmarshal(original[3], &theirReads) != nil {
			continue
		}
		myReads, _ := mine[3].([]any)
		limit := len(theirReads)
		if len(myReads) < limit {
			limit = len(myReads)
		}
		if _, seen := out["first_value_difference"]; !seen {
			for position := 0; position < limit; position++ {
				if canonical(myReads[position]) != string(theirReads[position]) {
					out["first_value_difference"] = map[string]any{"sequence": index, "read": position,
						"source": mine[2], "go": myReads[position], "original": string(theirReads[position])}
					break
				}
			}
		}
		if _, seen := out["first_thrown_difference"]; !seen {
			if canonical(mine[4]) != string(original[4]) {
				out["first_thrown_difference"] = map[string]any{"sequence": index,
					"source": mine[2], "go": mine[4], "original": string(original[4])}
			}
		}
		_, a := out["first_value_difference"]
		_, b := out["first_thrown_difference"]
		if a && b {
			break
		}
	}
	return out
}

func compareLive904Trace(reference string, goLog [][]any) (int, int, map[string]any, error) {
	b, err := os.ReadFile(reference)
	if err != nil {
		return 0, 0, nil, err
	}
	var trace struct {
		Log [][]json.RawMessage `json:"log"`
	}
	if err = json.Unmarshal(b, &trace); err != nil {
		return 0, 0, nil, err
	}
	// encoding/json escapes <, > and & by default; the original trace is plain
	// JSON.stringify output, so escaping must be off or identical strings differ.
	canonical := func(v any) (string, error) {
		var buffer bytes.Buffer
		encoder := json.NewEncoder(&buffer)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(v); err != nil {
			return "", err
		}
		return strings.TrimRight(buffer.String(), "\n"), nil
	}
	match := 0
	for index, original := range trace.Log {
		if index >= len(goLog) {
			return match, len(trace.Log), map[string]any{"sequence": index,
				"reason": "the original trace is longer than the Go run"}, nil
		}
		if len(original) < 5 {
			return match, len(trace.Log), map[string]any{"sequence": index,
				"reason": "original trace entry has no value log"}, nil
		}
		mine := goLog[index]
		// Entry layout on both sides: [pc, opcode, source, reads, thrown].
		for position, field := range []string{"pc", "opcode"} {
			got, err := canonical(mine[position])
			if err != nil {
				return match, len(trace.Log), nil, err
			}
			if got != string(original[position]) {
				return match, len(trace.Log), map[string]any{"sequence": index, "reason": field,
					"go": mine[position], "original": string(original[position])}, nil
			}
		}
		for position, field := range map[int]string{3: "reads", 4: "thrown"} {
			got, err := canonical(mine[position])
			if err != nil {
				return match, len(trace.Log), nil, err
			}
			if got != string(original[position]) {
				return match, len(trace.Log), map[string]any{"sequence": index, "reason": field,
					"go": mine[position], "original": string(original[position])}, nil
			}
		}
		match++
	}
	if len(goLog) > len(trace.Log) {
		return match, len(trace.Log), map[string]any{"sequence": len(trace.Log),
			"reason": "the Go run is longer than the original trace"}, nil
	}
	return match, len(trace.Log), nil, nil
}

// liveOwnDataSummary lists an object's own DATA properties for diagnostics.
// Accessors are named but never invoked, so no host getter fires here.
func liveOwnDataSummary(object vm.LiveObject, describe func(vm.LiveValue) any) string {
	owner, ok := object.(interface {
		OrdinaryOwnKeys() ([]vm.LiveValue, error)
		OwnProperty(vm.LiveValue) (vm.LiveProperty, bool, error)
	})
	if !ok {
		return ""
	}
	keys, err := owner.OrdinaryOwnKeys()
	if err != nil {
		return ""
	}
	parts := []string{}
	for _, key := range keys {
		if len(parts) >= 12 {
			parts = append(parts, "…")
			break
		}
		if key.Symbol != nil {
			parts = append(parts, "@@symbol")
			continue
		}
		property, present, err := owner.OwnProperty(key)
		if err != nil || !present {
			continue
		}
		if property.Accessor {
			parts = append(parts, key.Primitive.Str+"=<accessor>")
			continue
		}
		parts = append(parts, fmt.Sprintf("%s=%v", key.Primitive.Str, describe(property.Value)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// liveDigestInputLengths reports the sizes of everything the program hashed,
// and writes the largest to disk so it can be posted as a real /tl body.
func liveDigestInputLengths() []int {
	lengths := make([]int, 0, len(liveDigestInputs))
	largest := -1
	for i, in := range liveDigestInputs {
		lengths = append(lengths, len(in))
		if largest < 0 || len(in) > len(liveDigestInputs[largest]) {
			largest = i
		}
	}
	if largest >= 0 {
		_ = os.WriteFile("evidence/2026-10-20/go-chain/tl-payload.bin",
			liveDigestInputs[largest], 0600)
	}
	// Every digest input is kept so each can be profiled: a low distinct-byte
	// count means that part of the fingerprint is declared filler rather than a
	// real measurement.
	for i, in := range liveDigestInputs {
		_ = os.WriteFile(fmt.Sprintf("evidence/2026-10-20/go-chain/digest-%d.bin", i), in, 0600)
	}
	// The replay script for a real browser, so the canvas pixels can be
	// measured instead of declared.
	_ = os.WriteFile("evidence/2026-10-20/go-chain/canvas-replay.js",
		[]byte(liveCanvasReplayJS()), 0600)
	return lengths
}
