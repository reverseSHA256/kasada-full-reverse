package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// This uses original program words, the original loop/readers/control helpers,
// encrypted dispatch and regenerator initializer. Host clock/random inputs are
// fixed and networking is unavailable. It is a local bootstrap oracle, not a
// browser or proof of application/header completion.
func liveBootstrapKernelProbes(input, reference, out, at string) error {
	return liveBootstrapKernelHostProbes(input, reference, out, at, false)
}

func liveBootstrapKernelHostProbes(input, reference, out, at string, domBoundary bool) error {
	return liveBootstrapKernelProfileProbes(input, reference, out, at, domBoundary, false)
}

func liveBootstrapKernelProfileProbes(input, reference, out, at string, domBoundary, iframeHost bool) error {
	return liveBootstrapKernelEnvironmentProbes(input, reference, out, at, domBoundary, iframeHost, false, false)
}

func liveBootstrapKernelEnvironmentProbes(input, reference, out, at string, domBoundary, iframeHost, encoderAvailable, parentHost bool) error {
	return liveBootstrapKernelFingerprintProbes(input, reference, out, at, domBoundary, iframeHost, encoderAvailable, parentHost, false)
}

// liveBootstrapKernelFingerprintProbes adds the declared fingerprint DOM
// fixture on top of the parent profile when fingerprintHost is set.
func liveBootstrapKernelFingerprintProbes(input, reference, out, at string, domBoundary, iframeHost, encoderAvailable, parentHost, fingerprintHost bool) error {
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
		return fmt.Errorf("explicit source extraction timestamp required: %w", err)
	}
	var original struct {
		Program    []int64
		Table      map[string]json.RawMessage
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
		return fmt.Errorf("original bootstrap words differ from Go extraction")
	}
	if extraction.Program.StringTable == nil {
		return fmt.Errorf("original bootstrap table absent")
	}
	canonical, err := json.Marshal(struct {
		Ints  []int64         `json:"ints"`
		Table json.RawMessage `json:"string_table"`
	}{original.Program, original.Table["b"]})
	if err != nil {
		return err
	}
	var expected vm.Program
	if err = json.Unmarshal(canonical, &expected); err != nil {
		return err
	}
	units := vm.UTF16Units(*extraction.Program.StringTable)
	if expected.StringTable == nil || !reflect.DeepEqual(units, vm.UTF16Units(*expected.StringTable)) {
		return fmt.Errorf("original bootstrap table differs from Go extraction")
	}
	const regenStart = "function G(e){return e.R[t[e.R[0]++]>>5]}var W="
	start := strings.Index(string(source), regenStart)
	if start < 0 || strings.Count(string(source), regenStart) != 1 {
		return fmt.Errorf("original regenerator boundary absent")
	}
	start += len(regenStart)
	end := strings.Index(string(source)[start:], ";function m(e){")
	if end < 0 {
		return fmt.Errorf("original regenerator end absent")
	}
	regen := string(source)[start : start+end]
	module, _, err := originalDispatchModule(string(source))
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	data := []liveKernelCase{{Name: "original-bootstrap", Words: extraction.Program.Ints, Table: units}}
	cases, _ := json.Marshal(data)
	harness := strings.Replace(liveKernelHarness, "c=t.length", "c="+fmt.Sprint(extraction.OriginalWords), 1)
	harness = strings.Replace(harness, "W={}", "W="+regen, 1)
	harness = strings.Replace(harness, "u[NaN](147);", "", 1)
	// State setup is deliberately explicit and independently recorded. No
	// original helper/handler is patched to bypass a missing browser operation.
	harness = strings.Replace(harness, "var I=h()", `globalThis.window=globalThis;globalThis.KPSDK={now:function(){return 0},scriptStart:0};globalThis.fetch=function(){throw new Error("reference network disabled")};Math.random=function(){return 0.125};Date.now=function(){return `+fmt.Sprint(when.UnixMilli())+`};var I=h()`, 1)
	if domBoundary {
		host := `var hostEvents=[];globalThis.document={createElement:function(){hostEvents.push({api:"document.createElement",args:Array.prototype.map.call(arguments,wire)});throw new TypeError("unimplemented controlled DOM boundary")}};`
		if iframeHost {
			host = bootstrapIframeReferenceHost
			if encoderAvailable {
				host = strings.Replace(host, `throw new TypeError("declared TextEncoder host boundary")`, `return require("node:util").TextEncoder`, 1)
			}
			if parentHost {
				host += bootstrapParentReferenceHost
				host += bootstrapBrowserFixtureJS()
				host += bootstrapTimerFixtureJS
				host += bootstrapCryptoFixtureJS
				host += bootstrapStreamFixtureJS
				host += bootstrapWindowFixtureJS()
				host += bootstrapXHRFixtureJS
				if fingerprintHost {
					host += bootstrapDOMFixtureJS()
					host += bootstrapBrowserProtoJS()
					host += bootstrapDateClockJS
				}
			}
		}
		harness = strings.Replace(harness, "var I=h()", host+`var I=h()`, 1)
		harness = strings.Replace(harness, "return {name:data.name,error:error,", `return {host_events:hostEvents,name:data.name,error:error,`, 1)
	}
	manifest := map[string]any{"source_sha256": digest(source), "reference_sha256": digest(ref), "extraction_at": at, "time_key": extraction.TimeKey, "program_words": len(extraction.Program.Ints), "original_words": extraction.OriginalWords, "program_matches_go_extraction": true, "regenerator_sha256": digest([]byte(regen)), "host_inputs": map[string]any{"Date.now": when.UnixMilli(), "Math.random": 0.125, "KPSDK.now": 0, "KPSDK.scriptStart": 0, "window": "globalThis", "network": "unavailable; no target request is authorized or attempted"}, "limitation": "Local original-program bootstrap with explicit controlled host inputs, not browser/application/header completion"}
	if domBoundary {
		manifest["document_host"] = "Explicit controlled object: createElement records primitive/coarse arguments, then throws TypeError. This is a dependency probe, not a browser DOM implementation."
	}
	if iframeHost {
		manifest["document_host"] = "Declared single-div/iframe dependency fixture, with exact node identity, attachment state and a fresh Node-vm JSON namespace. TextEncoder access deliberately throws TypeError. No HTML parser, real DOM/Window, fresh browser, fingerprint or header completion is claimed."
		manifest["clean_realm_host"] = "Node node:vm.runInNewContext(\"JSON\"); unavailable in goja/QJS without an equivalent cross-realm host."
		manifest["encoder_available"] = encoderAvailable
		manifest["parent_host"] = parentHost
		manifest["fingerprint_host"] = fingerprintHost
		if fingerprintHost {
			manifest["date_clock"] = "TZ=UTC for the Node process; globalThis.Date is a Proxy whose construct/apply traps substitute the declared Date.now value when no argument is given. Function.prototype.toString(Date) and Date.prototype.constructor identity therefore differ from an unwrapped realm."
			manifest["fingerprint_host_description"] = "Declared fingerprint DOM fixture (livedomfixture.go): canvas 2D, WebGL, iframe, input, media, Worker, getComputedStyle, document methods. Values are constants or pure functions of SDK input, shared byte for byte with Go. Not a browser or a real device."
		}
		if parentHost {
			manifest["event_loop"] = "Parent profile: after the synchronous sweep the harness yields to two setImmediate macrotasks so every promise job (including jobs queued by jobs) runs; then declared timers fire in virtual (at,id) order, each followed by a full job drain, up to the shared limit; then it reports. sync_steps/sync_host_events mark the boundary; timer.fire/timer.error host events mark each fire. Date.now stays fixed and performance.now is the declared counter; virtual time is not reflected in either."
			manifest["parent_host_description"] = "Declared top-level parent object: postMessage records structural own-data argument snapshots without invoking accessors and returns undefined. No browser Window, origin, delivery or event loop. performance.now is a declared counter clock returning 1, 2, 3... ms with a receiver brand check. Error.stackTraceLimit=0 makes V8 stacks header-only. navigator/screen/location are declared synthetic getter fixtures from bootstrapBrowserFixture (recorded as host events)."
		}
		if encoderAvailable {
			manifest["document_host"] = "Declared single-div/iframe fixture with attached node identity and fresh Node-vm JSON. TextEncoder returns the outer Node util.TextEncoder, preserving its alias to globalThis.TextEncoder. This is not a browser or an independently created browser TextEncoder realm."
		}
	}
	for _, variant := range []string{"baseline", "traced"} {
		helpers, hashes, err := originalLiveKernelHelpers(string(source), variant == "traced")
		if err != nil {
			return err
		}
		limit := "steps.length>20000"
		if parentHost {
			limit = "steps.length>500000"
		}
		helpers = strings.Replace(helpers, "steps.length>4000", limit, 1)
		script := strings.NewReplacer("DISPATCH_MODULE", module, "CASES", string(cases), "HELPERS", helpers).Replace(harness)
		if parentHost {
			// Long strings are digested so the extended trace fits in memory; the Go
			// comparator applies the identical rule.
			if strings.Count(script, `function wire(value){`) != 1 {
				return fmt.Errorf("kernel wire boundary count mismatch")
			}
			script = strings.Replace(script, `function wire(value){`, `function wire(value){if(typeof value==="string"&&value.length>256){var buf=Buffer.alloc(value.length*2);for(var q=0;q<value.length;q++)buf.writeUInt16BE(value.charCodeAt(q),2*q);return {kind:"string",length:value.length,sha256:require("node:crypto").createHash("sha256").update(buf).digest("hex")}}`, 1)
		}
		flag := "false"
		if variant == "traced" {
			flag = "true"
		}
		script = strings.Replace(script, "var baseline=run(data,false),traced=run(data,true);", "var baseline=run(data,"+flag+"),traced=baseline;", 1)
		if parentHost {
			// Driven event loop: after the synchronous sweep, run returns a
			// finisher; the microtask queue is drained by yielding to two
			// setImmediate macrotasks (declared timers never fire), then the
			// terminal snapshot is taken. sync_steps marks the boundary.
			script = must(script, `var error="";try{m(I)}catch(e){error=errorWire(e)}`, `var error="";try{m(I)}catch(e){error=errorWire(e)}var syncSteps=steps.length,syncEvents=hostEvents.length;`)
			script = must(script, `return {host_events:hostEvents,name:data.name,error:error,`, `var finish=function(){return {host_events:hostEvents,sync_steps:syncSteps,sync_host_events:syncEvents,timers_fired:finish.timersFired,name:data.name,error:error,`)
			script = must(script, `pending:wire(I.U),steps:steps};}`, `pending:wire(I.U),steps:steps}};finish.driveTimers=driveTimers;finish.settle=settleJobs;return finish;}`)
			script = must(script, `for(var data of cases){var baseline=run(data,`+flag+`),traced=baseline;`, `(async function(){for(var data of cases){var finish=run(data,`+flag+`);await finish.settle();finish.timersFired=await finish.driveTimers(`+fmt.Sprint(bootstrapTimerLimit)+`);var baseline=finish(),traced=baseline;`)
			script = must(script, `else console.log(JSON.stringify(report));})();`, `else process.stdout.write(JSON.stringify(report)+"\n");})();})();`)
		}
		path := filepath.Join(out, "original-bootstrap-"+variant+".js")
		if err = os.WriteFile(path, []byte(script), 0600); err != nil {
			return err
		}
		manifest["helper_sha256"] = hashes
		manifest[variant+"_script_sha256"] = digest([]byte(script))
		// Required preprocessing runs on the generated wrapper before its new
		// bootstrap output informs production changes.
		if err = preprocess(path, filepath.Join(out, "preprocess-"+variant)); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
		command := exec.CommandContext(ctx, "node", "--max-old-space-size=12288", path)
		// Declared zone input shared with Go (LiveCoreRealm Date is UTC-only).
		command.Env = append(os.Environ(), "TZ=UTC")
		result, runErr := command.Output()
		cancel()
		if runErr != nil {
			if e, ok := runErr.(*exec.ExitError); ok {
				_ = os.WriteFile(filepath.Join(out, variant+"-failed.log"), e.Stderr, 0600)
			}
			return runErr
		}
		if !json.Valid(result) {
			return fmt.Errorf("invalid original bootstrap report")
		}
		if err = os.WriteFile(filepath.Join(out, "node-"+variant+".json"), result, 0600); err != nil {
			return err
		}
		goja, err := runGojaReference(script)
		if err != nil {
			if iframeHost {
				if err = writeJSON(filepath.Join(out, "goja-"+variant+"-unavailable.json"), map[string]any{"available": false, "runtime": "goja", "error": err.Error(), "limitation": "The declared Node-vm fresh-realm host is unavailable. This is not a returned original-program result."}); err != nil {
					return err
				}
				continue
			}
			return err
		}
		if err = os.WriteFile(filepath.Join(out, "goja-"+variant+".json"), goja, 0600); err != nil {
			return err
		}
	}
	return writeJSON(filepath.Join(out, "manifest.json"), manifest)
}

// bootstrapDateClockJS makes new Date() with no arguments read the declared
// Date.now clock instead of the host clock, matching the Go realm. It wraps the
// realm Date in a Proxy with construct/apply traps only; every other read
// forwards to the real Date. Recorded as a declared host input.
const bootstrapDateClockJS = `(function(){var RealDate=Date;globalThis.Date=new Proxy(RealDate,{construct:function(t,a,n){return Reflect.construct(t,a.length?a:[t.now()],n)},apply:function(t){return new RealDate(t.now()).toString()}})})();`

func must(s, old, new string) string {
	if strings.Count(s, old) != 1 {
		panic("harness anchor missing: " + old)
	}
	return strings.Replace(s, old, new, 1)
}

func verifyLiveBootstrapKernel(input, reference, out string) error {
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	ref, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	mb, err := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil {
		return err
	}
	var manifest struct {
		SourceSHA256    string `json:"source_sha256"`
		ReferenceSHA256 string `json:"reference_sha256"`
		ExtractionAt    string `json:"extraction_at"`
		BaselineSHA256  string `json:"baseline_script_sha256"`
		TracedSHA256    string `json:"traced_script_sha256"`
		CleanRealmHost  string `json:"clean_realm_host"`
	}
	if err = json.Unmarshal(mb, &manifest); err != nil {
		return err
	}
	if manifest.SourceSHA256 != digest(source) || manifest.ReferenceSHA256 != digest(ref) {
		return fmt.Errorf("bootstrap source/reference identity mismatch")
	}
	for _, variant := range []struct{ name, hash string }{{"baseline", manifest.BaselineSHA256}, {"traced", manifest.TracedSHA256}} {
		b, err := os.ReadFile(filepath.Join(out, "original-bootstrap-"+variant.name+".js"))
		if err != nil {
			return err
		}
		if digest(b) != variant.hash {
			return fmt.Errorf("bootstrap script identity mismatch")
		}
	}
	var original struct {
		Program    []int64
		Table      map[string]json.RawMessage
		HandlerKey uint16 `json:"handler_key"`
	}
	if err = json.Unmarshal(ref, &original); err != nil {
		return err
	}
	when, err := time.Parse(time.RFC3339Nano, manifest.ExtractionAt)
	if err != nil {
		return err
	}
	extraction, err := vm.ExtractLiveScript(string(source), when, original.HandlerKey)
	if err != nil {
		return err
	}
	canonical, err := json.Marshal(struct {
		Ints  []int64         `json:"ints"`
		Table json.RawMessage `json:"string_table"`
	}{original.Program, original.Table["b"]})
	if err != nil {
		return err
	}
	var expected vm.Program
	if err = json.Unmarshal(canonical, &expected); err != nil {
		return err
	}
	if !reflect.DeepEqual(extraction.Program.Ints, expected.Ints) || expected.StringTable == nil || extraction.Program.StringTable == nil || *extraction.Program.StringTable != *expected.StringTable {
		return fmt.Errorf("bootstrap program/table differs from original source extraction")
	}
	if err = writeJSON(filepath.Join(out, "source-verification.json"), map[string]any{"source_sha256": digest(source), "reference_sha256": digest(ref), "program_matches_original": true, "table_matches_original": true, "program_words": len(expected.Ints), "table_units": len(vm.UTF16Units(*expected.StringTable)), "extraction_at": manifest.ExtractionAt}); err != nil {
		return err
	}
	if manifest.CleanRealmHost != "" {
		return verifyNodeOnlyBootstrap(out)
	}
	reports, hashes := map[string][]byte{}, map[string]string{}
	for _, runtime := range []string{"node", "goja", "frida"} {
		for _, variant := range []string{"baseline", "traced"} {
			name := runtime + "-" + variant + ".json"
			b, err := os.ReadFile(filepath.Join(out, name))
			if err != nil {
				return err
			}
			reports[name] = b
			hashes[name] = digest(b)
		}
	}
	results, err := matchingLiveKernelReports(reports, []string{"original-bootstrap"})
	if err != nil {
		// Preserve the first exact disagreement for each runtime, without
		// excluding fields or turning a local profile into engine equivalence.
		var baseline struct{ Results []map[string]any }
		if parseErr := json.Unmarshal(reports["node-traced.json"], &baseline); parseErr != nil {
			return parseErr
		}
		differences := []map[string]any{}
		for _, runtime := range []string{"goja", "frida"} {
			var report struct{ Results []map[string]any }
			if parseErr := json.Unmarshal(reports[runtime+"-traced.json"], &report); parseErr != nil {
				return parseErr
			}
			if len(report.Results) != 1 || len(baseline.Results) != 1 {
				return fmt.Errorf("bootstrap result count mismatch")
			}
			a, b := baseline.Results[0], report.Results[0]
			item := map[string]any{"runtime": runtime, "terminal_equal": reflect.DeepEqual(a["baseline"], b["baseline"])}
			x, y := a["steps"].([]any), b["steps"].([]any)
			item["node_steps"], item["runtime_steps"] = len(x), len(y)
			for i := 0; i < len(x) && i < len(y); i++ {
				if !reflect.DeepEqual(x[i], y[i]) {
					ax, by := x[i].(map[string]any), y[i].(map[string]any)
					fields := map[string]any{}
					for key, value := range ax {
						if !reflect.DeepEqual(value, by[key]) {
							fields[key] = map[string]any{"node": value, "runtime": by[key]}
						}
					}
					item["first_changed_step"], item["fields"] = i, fields
					break
				}
			}
			differences = append(differences, item)
		}
		if writeErr := writeJSON(filepath.Join(out, "runtime-verification.json"), map[string]any{"reports": 6, "runtime_sha256": hashes, "all_runtime_trace_fields_match": false, "differences": differences, "comparison_error": err.Error(), "limitation": "Exact runtime profiles retained. No differing field is ignored and application completion is not asserted."}); writeErr != nil {
			return writeErr
		}
		return err
	}
	var observed struct {
		Baseline map[string]any
		Steps    []json.RawMessage
	}
	if err = json.Unmarshal(results[0], &observed); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "runtime-verification.json"), map[string]any{"reports": 6, "steps": len(observed.Steps), "runtime_sha256": hashes, "baseline_matches_traced": true, "all_runtime_trace_fields_match": true, "terminal_error": observed.Baseline["error"], "limitation": "Original program bootstrap stops at the absent browser dependency. Cross-runtime matching does not establish SDK/header completion."})
}
