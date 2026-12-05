package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// A bootstrap scope token retains identity for metadata/fast calls. Scope
// reflection remains explicitly unavailable; it must not invent properties.
// bootstrapTimerLimit bounds declared timer fires per run on both sides.
const bootstrapTimerLimit = 200

type bootstrapScopeToken struct{ scope *vm.LiveScope }

func (s *bootstrapScopeToken) VMScope() *vm.LiveScope { return s.scope }
func (s *bootstrapScopeToken) Get(vm.LiveValue) (vm.LiveValue, error) {
	return vm.LiveValue{}, fmt.Errorf("bootstrap scope reflection is not implemented")
}
func (s *bootstrapScopeToken) Set(vm.LiveValue, vm.LiveValue) error {
	return fmt.Errorf("bootstrap scope reflection is not implemented")
}
func (s *bootstrapScopeToken) Has(vm.LiveValue) (bool, error) {
	return false, fmt.Errorf("bootstrap scope reflection is not implemented")
}

func runLiveBootstrapGo(input, reference, trace, out, at string) error {
	return runLiveBootstrapHostGo(input, reference, trace, out, at, false)
}

func runLiveBootstrapHostGo(input, reference, trace, out, at string, domBoundary bool) error {
	return runLiveBootstrapOptions(input, reference, trace, out, at, domBoundary, false)
}

func runLiveBootstrapOptions(input, reference, trace, out, at string, domBoundary, jsonWrappers bool) error {
	return runLiveBootstrapProfileGo(input, reference, trace, out, at, domBoundary, jsonWrappers, false)
}

func runLiveBootstrapProfileGo(input, reference, trace, out, at string, domBoundary, jsonWrappers, iframeHost bool) error {
	return runLiveBootstrapEnvironmentGo(input, reference, trace, out, at, domBoundary, jsonWrappers, iframeHost, false, false)
}

func runLiveBootstrapEnvironmentGo(input, reference, trace, out, at string, domBoundary, jsonWrappers, iframeHost, encoderAvailable, parentHost bool) error {
	return runLiveBootstrapFingerprintGo(input, reference, trace, out, at, domBoundary, jsonWrappers, iframeHost, encoderAvailable, parentHost, false)
}

// runLiveBootstrapFingerprintGo adds the declared fingerprint DOM fixture
// (livedomfixture.go) on top of the parent profile when fingerprintHost is set.
func runLiveBootstrapFingerprintGo(input, reference, trace, out, at string, domBoundary, jsonWrappers, iframeHost, encoderAvailable, parentHost, fingerprintHost bool) error {
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	ref, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	when, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return err
	}
	var original struct {
		Program    []int64
		HandlerKey uint16 `json:"handler_key"`
	}
	if err = json.Unmarshal(ref, &original); err != nil {
		return err
	}
	extraction, err := vm.ExtractLiveScript(string(source), when, original.HandlerKey)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(extraction.Program.Ints, original.Program) {
		return fmt.Errorf("bootstrap words differ from original extraction")
	}
	r, err := vm.NewLiveCoreRealm()
	if err != nil {
		return err
	}
	r.Now = func() float64 { return float64(when.UnixMilli()) }
	r.Random = func() float64 { return 0.125 }
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	number := func(n float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(n)) }
	object := func() (*vm.LiveOrdinaryObject, error) {
		return vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	}
	set := func(o vm.LiveObject, k string, v vm.LiveValue) error { return o.Set(str(k), v) }
	if err = set(r.Global, "window", vm.LiveValue{Object: r.Global}); err != nil {
		return err
	}
	if encoderAvailable {
		// The original Node oracle reads Node's own global performance. Its
		// invocation is not observed in the oracle, so no clock is supplied.
		var clock func() (float64, error)
		if parentHost {
			// Node global btoa, as the original oracle sees it.
			if err = r.InstallNodeBtoa(); err != nil {
				return err
			}
			// Declared Error.stackTraceLimit=0, matching the original oracle.
			if err = r.EnableV8HeaderStack(); err != nil {
				return err
			}
			// Declared deterministic clock shared with the original oracle.
			ticks := 0.0
			clock = func() (float64, error) { ticks++; return ticks, nil }
		}
		if _, err = vm.InstallLivePerformance(r, clock); err != nil {
			return err
		}
	}
	domCalls := []bootstrapHostCall{}
	var timers *bootstrapTimerQueue
	var cleanWindow vm.LiveValue
	if iframeHost {
		if cleanWindow, err = installBootstrapIframeProfileHost(r, func(api string, args []vm.LiveValue) {
			domCalls = append(domCalls, bootstrapHostCall{api, append([]vm.LiveValue{}, args...)})
		}, encoderAvailable); err != nil {
			return err
		}
		if parentHost {
			parent, err := object()
			if err != nil {
				return err
			}
			// Declared top-level parent fixture matching the original oracle:
			// postMessage records its arguments and returns undefined.
			post, err := r.NativeFunction("postMessage", 0, false, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
				for _, a := range args {
					if a.Object != nil {
						return vm.LiveValue{}, fmt.Errorf("parent.postMessage object snapshot is not implemented")
					}
				}
				domCalls = append(domCalls, bootstrapHostCall{"parent.postMessage", append([]vm.LiveValue{}, args...)})
				return vm.LivePrimitive(vm.Undefined()), nil
			})
			if err != nil {
				return err
			}
			if err = set(parent, "postMessage", vm.LiveValue{Object: post}); err != nil {
				return err
			}
			if err = set(r.Global, "parent", vm.LiveValue{Object: parent}); err != nil {
				return err
			}
			if err = installBootstrapBrowserFixture(r, func(api string, args []vm.LiveValue) {
				domCalls = append(domCalls, bootstrapHostCall{api, append([]vm.LiveValue{}, args...)})
			}); err != nil {
				return err
			}
			if timers, err = installBootstrapTimerFixture(r, func(api string, args []vm.LiveValue) {
				domCalls = append(domCalls, bootstrapHostCall{api, append([]vm.LiveValue{}, args...)})
			}); err != nil {
				return err
			}
			if err = installBootstrapCryptoFixture(r, func(api string, args []vm.LiveValue) {
				domCalls = append(domCalls, bootstrapHostCall{api, append([]vm.LiveValue{}, args...)})
			}); err != nil {
				return err
			}
			if err = installBootstrapStreamFixture(r, func(api string, args []vm.LiveValue) {
				domCalls = append(domCalls, bootstrapHostCall{api, append([]vm.LiveValue{}, args...)})
			}); err != nil {
				return err
			}
			if err = installBootstrapWindowFixture(r, func(api string, args []vm.LiveValue) {
				domCalls = append(domCalls, bootstrapHostCall{api, append([]vm.LiveValue{}, args...)})
			}); err != nil {
				return err
			}
			if err = installBootstrapXHRFixture(r, func(api string, args []vm.LiveValue) {
				domCalls = append(domCalls, bootstrapHostCall{api, append([]vm.LiveValue{}, args...)})
			}); err != nil {
				return err
			}
			if fingerprintHost {
				if err = installBootstrapDOMFixture(r, func(api string, args []vm.LiveValue) {
					domCalls = append(domCalls, bootstrapHostCall{api, append([]vm.LiveValue{}, args...)})
				}, cleanWindow); err != nil {
					return err
				}
				if _, err = installBootstrapBrowserProto(r, func(api string, args []vm.LiveValue) {
					domCalls = append(domCalls, bootstrapHostCall{api, append([]vm.LiveValue{}, args...)})
				}); err != nil {
					return err
				}
			}
		}
	} else if domBoundary {
		document, err := object()
		if err != nil {
			return err
		}
		create, err := r.NativeFunction("createElement", 0, false, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
			domCalls = append(domCalls, bootstrapHostCall{"document.createElement", append([]vm.LiveValue{}, args...)})
			return vm.LiveValue{}, r.Coercion.TypeError("unimplemented controlled DOM boundary")
		})
		if err != nil {
			return err
		}
		if err = set(document, "createElement", vm.LiveValue{Object: create}); err != nil {
			return err
		}
		if err = set(r.Global, "document", vm.LiveValue{Object: document}); err != nil {
			return err
		}
	}
	kpsdk, err := object()
	if err != nil {
		return err
	}
	now, err := r.NativeFunction("now", 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) { return number(0), nil })
	if err != nil {
		return err
	}
	if err = set(kpsdk, "now", vm.LiveValue{Object: now}); err != nil {
		return err
	}
	if err = set(kpsdk, "scriptStart", number(0)); err != nil {
		return err
	}
	if err = set(r.Global, "KPSDK", vm.LiveValue{Object: kpsdk}); err != nil {
		return err
	}
	// The original harness passes the realm Promise (M=Promise) in env[0].
	promise := r.Promise
	// The original harness passes the exact bundled regenerator-runtime as W.
	regen, err := vm.InstallLiveRegenerator(r)
	if err != nil {
		return err
	}
	regenerator := regen.Exports
	dispatch, err := vm.NewLiveDispatch(string(source), extraction, vm.LiveDispatchRuntime{Functions: r.Functions, ArrayPrototype: vm.LiveValue{Object: r.ArrayPrototype}})
	if err != nil {
		return err
	}
	envArray, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 2)
	if err != nil {
		return err
	}
	if err = set(envArray, "0", vm.LiveValue{Object: promise}); err != nil {
		return err
	}
	if err = set(envArray, "1", vm.LiveValue{Object: regenerator}); err != nil {
		return err
	}
	host := r.HandlerIO()
	scopeTokens := map[*vm.LiveScope]vm.LiveValue{}
	host.Closures = &vm.LiveClosureRuntime{MetadataKey: str("metadata"), ScopeValue: func(s *vm.LiveScope) vm.LiveValue {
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
	host.Calls = &vm.LiveCallRuntime{MetadataKey: str("metadata")}
	slots, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
	if err != nil {
		return err
	}
	root := &vm.LiveScope{This: vm.LiveValue{Object: r.Global}, Callee: vm.LivePrimitive(vm.Null()), Slots: slots, Caller: &vm.LiveControlFrame{PC: number(0)}}
	state := &vm.LiveControlState{Frame: &vm.LiveControlFrame{PC: number(1), Scope: root}}
	initialFrame := state.Frame
	kernel, err := vm.NewLiveKernel(extraction.Program.Ints, vm.UTF16Units(*extraction.Program.StringTable), dispatch, host, [4]vm.LiveValue{{Object: r.Global}, {Object: envArray}, {}, {Object: dispatch}})
	if err != nil {
		return err
	}
	kernel.Limit = 20000
	if parentHost {
		kernel.Limit = 500000
	}
	steps := []*vm.LiveKernelStep{}
	kernel.Observe = func(step *vm.LiveKernelStep) { steps = append(steps, step) }
	errorWire := func(err error) string {
		if err == nil {
			return ""
		}
		var thrown *vm.LiveThrown
		if !errors.As(err, &thrown) {
			return "go-error:" + err.Error()
		}
		if _, ok := thrown.Value.Object.(*vm.LiveErrorObject); ok {
			name, e := thrown.Value.Object.Get(str("name"))
			if e != nil {
				return "go-error:error-name"
			}
			return "error:" + name.Primitive.Str
		}
		return "throw:" + thrown.Value.Primitive.Source()
	}
	runErr := kernel.Run(state)
	syncSteps, syncHost := len(steps), len(domCalls)
	var drainErr error
	timersFired := 0
	if parentHost && runErr == nil {
		// Driven event loop, matching the Node oracle: drain every promise job
		// after the synchronous sweep, then fire declared timers in virtual
		// time order with a drain after each. Reactions re-enter the VM, so
		// the async continuation is traced and compared like any step.
		drainErr = r.DrainMicrotasks(200000)
		if drainErr == nil && timers != nil {
			timersFired, drainErr = timers.Run(r, bootstrapTimerLimit, func(api string, args []vm.LiveValue) {
				domCalls = append(domCalls, bootstrapHostCall{api, append([]vm.LiveValue{}, args...)})
			}, errorWire)
		}
	}
	// Task #1: after the synchronous sweep, drain the promise job queue. Each
	// reaction re-enters the VM, so the awaited async continuation runs here.
	// This is Go-side only: the original harness is a single synchronous sweep
	// and never drives its loop, so these steps have no oracle counterpart yet
	// and are recorded separately rather than compared.
	wire := func(v vm.LiveValue) map[string]any {
		if v.Symbol != nil {
			return map[string]any{"kind": "symbol"}
		}
		if v.Object != nil {
			if _, ok := v.Object.(*vm.LiveErrorObject); ok {
				name, e := v.Object.Get(str("name"))
				if e != nil {
					return map[string]any{"kind": "go-error"}
				}
				return map[string]any{"kind": "error", "name": name.Primitive.Str}
			}
			switch v.Object {
			case r.Global:
				return map[string]any{"kind": "global"}
			case dispatch:
				return map[string]any{"kind": "dispatch"}
			case dispatch.Mapping:
				return map[string]any{"kind": "mapping"}
			}
			if _, ok := v.Object.(vm.LiveCallable); ok {
				return map[string]any{"kind": "function"}
			}
			if _, ok := v.Object.(*vm.LiveArray); ok {
				return map[string]any{"kind": "array"}
			}
			return map[string]any{"kind": "object"}
		}
		switch v.Primitive.Kind {
		case vm.KindNumber:
			return map[string]any{"kind": "number", "bits": fmt.Sprintf("%016x", math.Float64bits(v.Primitive.Num))}
		case vm.KindString:
			units := vm.UTF16Units(v.Primitive.Str)
			if parentHost && len(units) > 256 {
				buf := make([]byte, 2*len(units))
				for i, u := range units {
					buf[2*i], buf[2*i+1] = byte(u>>8), byte(u)
				}
				sum := sha256.Sum256(buf)
				return map[string]any{"kind": "string", "length": len(units), "sha256": hex.EncodeToString(sum[:])}
			}
			return map[string]any{"kind": "string", "units": vm.UTF16Units(v.Primitive.Str)}
		case vm.KindBoolean:
			return map[string]any{"kind": "boolean", "boolean": v.Primitive.Bool}
		case vm.KindNull:
			return map[string]any{"kind": "null"}
		default:
			return map[string]any{"kind": "undefined"}
		}
	}
	var wrapperResults []any
	if jsonWrappers {
		wrapperResults, err = runLiveJSONWrapperCases(r, kernel, host, state, extraction.Handlers[82], &steps, wire)
		if err != nil {
			return err
		}
	}
	frames := map[*vm.LiveControlFrame]int{}
	frameID := func(f *vm.LiveControlFrame) int {
		if id, ok := frames[f]; ok {
			return id
		}
		id := len(frames) + 1
		frames[f] = id
		return id
	}
	actual := []map[string]any{}
	for i, step := range steps {
		id, after := frameID(step.Frame), frameID(step.FrameAfter)
		reads := []any{}
		for _, read := range step.Reads {
			reads = append(reads, map[string]any{"kind": read.Kind, "pc": wire(read.PC), "end": wire(read.End), "value": wire(read.Value), "threw": read.Error != nil})
		}
		actual = append(actual, map[string]any{"sequence": i, "pc": wire(step.PC), "opcode": wire(step.Opcode), "frame": id, "source": step.Source, "reads": reads, "halt": step.Halt, "error": errorWire(step.Error), "lookup_error": errorWire(step.LookupError), "next_pc": wire(step.NextPC), "frame_after": after})
	}
	// Normalize JSON number representations before exact field comparison.
	b, err := json.Marshal(actual)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(b, &actual); err != nil {
		return err
	}
	oracle, err := os.ReadFile(trace)
	if err != nil {
		return err
	}
	var report struct {
		Results []struct {
			Steps          []map[string]any
			Traced         map[string]any
			FrameRecords   json.RawMessage `json:"frame_records"`
			ClosureRecords json.RawMessage `json:"closure_records"`
		}
	}
	if err = json.Unmarshal(oracle, &report); err != nil {
		return err
	}
	if len(report.Results) != 1 {
		return fmt.Errorf("expected one original bootstrap run")
	}
	matching := 0
	var difference map[string]any
	for i, step := range actual {
		if i >= len(report.Results[0].Steps) {
			difference = map[string]any{"sequence": i, "reason": "Go has extra steps"}
			break
		}
		expected := report.Results[0].Steps[i]
		if !reflect.DeepEqual(step, expected) {
			difference = map[string]any{"sequence": i, "go": step, "original": expected}
			break
		}
		matching++
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "go-steps.json"), actual); err != nil {
		return err
	}
	registers := func(frame *vm.LiveControlFrame) ([]any, error) {
		values := []any{}
		for _, i := range kernel.OwnRegisterIndices(frame) {
			v, err := kernel.Register(frame, i)
			if err != nil {
				return nil, err
			}
			values = append(values, map[string]any{"index": i, "value": wire(v)})
		}
		return values, nil
	}
	currentRegisters, err := registers(state.Frame)
	if err != nil {
		return err
	}
	initialRegisters, err := registers(initialFrame)
	if err != nil {
		return err
	}
	rootSlots := []any{}
	keys, err := slots.OrdinaryOwnKeys()
	if err != nil {
		return err
	}
	for _, key := range keys {
		_, enumerable, err := slots.OrdinaryOwnEnumerable(key)
		if err != nil {
			return err
		}
		if enumerable {
			v, err := slots.Get(key)
			if err != nil {
				return err
			}
			rootSlots = append(rootSlots, map[string]any{"key": key.Primitive.Str, "value": wire(v)})
		}
	}
	terminal := map[string]any{"name": "original-bootstrap", "error": errorWire(runErr), "registers": currentRegisters, "initial_registers": initialRegisters, "slots": rootSlots, "pending": wire(state.Pending)}
	if parentHost {
		terminal["sync_steps"] = syncSteps
		terminal["sync_host_events"] = syncHost
	}
	if jsonWrappers {
		terminal["wrapper_results"] = wrapperResults
	}
	if domBoundary {
		events := []any{}
		for _, call := range domCalls {
			values := []any{}
			for _, v := range call.Args {
				values = append(values, wire(v))
			}
			events = append(events, map[string]any{"api": call.API, "args": values})
		}
		terminal["host_events"] = events
	}
	b, err = json.Marshal(terminal)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(b, &terminal); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "go-terminal.json"), terminal); err != nil {
		return err
	}
	terminalMatches := reflect.DeepEqual(terminal, report.Results[0].Traced)
	if len(report.Results[0].FrameRecords) > 0 {
		result, checkErr := verifyGoBootstrapCallers(steps, frames, report.Results[0].FrameRecords, report.Results[0].ClosureRecords)
		if checkErr != nil {
			_ = writeJSON(filepath.Join(out, "caller-verification.json"), map[string]any{"all_observed_identity_links_match": false, "error": checkErr.Error()})
			return checkErr
		}
		if err = writeJSON(filepath.Join(out, "caller-verification.json"), result); err != nil {
			return err
		}
	}
	if parentHost {
		asyncHost := domCalls[syncHost:]
		summary := map[string]any{"sync_steps": syncSteps, "async_steps": len(steps) - syncSteps, "timers_fired": timersFired, "timers_pending": len(timers.entries), "pending_jobs": len(r.PromiseJobs), "drain_error": fmt.Sprint(drainErr), "limitation": "Async continuation after the synchronous sweep, driven by DrainMicrotasks; compared step by step with the Node oracle's drained trace."}
		apis := []any{}
		for _, c := range asyncHost {
			args := []any{}
			for _, a := range c.Args {
				if a.Primitive.Kind == vm.KindString {
					s := a.Primitive.Str
					if len(s) > 300 {
						s = s[:300]
					}
					args = append(args, s)
				} else if a.Primitive.Kind == vm.KindNumber {
					args = append(args, a.Primitive.Num)
				} else {
					args = append(args, a.Primitive.Kind)
				}
			}
			apis = append(apis, map[string]any{"api": c.API, "args": args})
		}
		summary["async_host_events"] = apis
		if err = writeJSON(filepath.Join(out, "async-drain.json"), summary); err != nil {
			return err
		}
		if err = writeJSON(filepath.Join(out, "xhr-requests.json"), bootstrapXHRRequests(domCalls, syncHost)); err != nil {
			return err
		}
	}
	return writeJSON(filepath.Join(out, "verification.json"), map[string]any{"source_sha256": digest(source), "reference_sha256": digest(ref), "oracle_sha256": digest(oracle), "extraction_at": at, "steps": len(steps), "sync_steps": syncSteps, "drain_error": fmt.Sprint(drainErr), "matching_complete_steps": matching, "original_steps": len(report.Results[0].Steps), "first_difference": difference, "terminal_fields_match": terminalMatches, "error": errorWire(runErr), "final_pc": wire(state.Frame.PC), "limitation": "Pure-Go VM run of actual original program with an incomplete core realm and explicit unsupported host boundaries. Trace/terminal snapshots preserve primitive fields and coarse object kinds, not full heap equivalence. Matching the declared failing host boundary does not establish complete bootstrap/application/header behavior. No observed application values are replayed."})
}

// bootstrapXHRRequests groups the recorded XMLHttpRequest host calls into
// requests (open → setRequestHeader* → send) with full argument text, and
// decodes a `{"data":"<base64>"}` body through atob + the XOR transform
// (closure 5418, key omgtopkek) so the SDK's own report is readable. Phase
// marks whether the request was sent in the synchronous sweep or afterwards.
func bootstrapXHRRequests(calls []bootstrapHostCall, syncHost int) []map[string]any {
	text := func(v vm.LiveValue) string {
		if v.Primitive.Kind == vm.KindString {
			return v.Primitive.Str
		}
		if v.Primitive.Kind == vm.KindNumber {
			return vm.FormatNumber(v.Primitive.Num)
		}
		return fmt.Sprint(v.Primitive.Kind)
	}
	requests := []map[string]any{}
	var current map[string]any
	for i, c := range calls {
		phase := "sync"
		if i >= syncHost {
			phase = "async"
		}
		switch c.API {
		case "xhr.open":
			current = map[string]any{"phase": phase, "method": text(liveArgumentOf(c.Args, 0)), "url": text(liveArgumentOf(c.Args, 1)), "headers": map[string]string{}}
			requests = append(requests, current)
		case "xhr.setRequestHeader":
			if current != nil {
				current["headers"].(map[string]string)[text(liveArgumentOf(c.Args, 0))] = text(liveArgumentOf(c.Args, 1))
			}
		case "xhr.send":
			if current == nil {
				continue
			}
			body := text(liveArgumentOf(c.Args, 0))
			current["body"] = body
			var wrapper struct{ Data string }
			if json.Unmarshal([]byte(body), &wrapper) == nil && wrapper.Data != "" {
				if raw, err := base64.StdEncoding.DecodeString(wrapper.Data); err == nil {
					units := make([]uint16, len(raw))
					for j, b := range raw {
						units[j] = uint16(b)
					}
					if plain, err := vm.TransformPayloadText(vm.UTF16String(units), "omgtopkek"); err == nil {
						current["decoded_data"] = plain
					}
				}
			}
			current = nil
		}
	}
	return requests
}

func liveArgumentOf(args []vm.LiveValue, i int) vm.LiveValue {
	if i < len(args) {
		return args[i]
	}
	return vm.LiveValue{}
}
