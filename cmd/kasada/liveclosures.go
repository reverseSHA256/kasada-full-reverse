package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// These changes affect only the controlled host and inputs. The recovered
// handler functions and f/j/D/h helpers remain byte-for-byte original.
func liveClosureProbes(input, reference, out string) error {
	return liveHandlerProbes(input, reference, out, liveClosureHarness(), liveClosureSpecs())
}

func liveClosureHarness() string {
	harness := liveCallsHarness
	harness = strings.Replace(harness, `original_result:wire(regs[2]),closure:closure`, `original_result:wire(regs[2]),original_pc:wire(regs[0]),closure:closure`, 1)
	harness = strings.Replace(harness, `function scope(){events.push("scope");return root}`, `function scope(){events.push("scope");return m==="null-scope"?null:root}`, 1)
	harness = strings.Replace(harness, `function closureRun(frame){events.push("vm-run");invokeSnapshots.push(snapshotFrame(frame));frame.R[2]=42}`, `function closureRun(frame){events.push("vm-run");invokeSnapshots.push(snapshotFrame(frame));if(m==="invoke-throw")throw 53;if(m==="invoke-frame-replace")frame.R=[0,frame.R[1],47];else frame.R[2]=42}`, 1)
	harness = strings.Replace(harness, `if(m==="read-throw"&&pos===args.length)throw 53;`, `if(m==="read-throw"&&pos===args.length)throw 53;if(m==="jump-reader-swap"&&op===10&&pos===args.length)state.R=swapped;`, 1)
	harness = strings.Replace(harness, `if(typeof v==="function")created=label(v,"created-function")}`, `if(typeof v==="function")created=label(v,"created-function");if(m==="store-throw")throw 53;if(m==="store-swaps-frame")state.R=swapped}`, 1)
	harness = strings.Replace(harness, `var savedDefine=NativeObject.defineProperty;`, `
if(m==="undefined-dispatch")root.I=undefined;
if(m==="null-dispatch"){root.I=null;state.s=new NativeMap([[123,null]])}
if(m==="zero-dispatch"){root.I=0;state.s=new NativeMap([[123,0]])}
if(m==="null-registry")state.s=null;
if(m==="duplicate-registry")state.s=new NativeMap([[123,"alpha"],[456,"alpha"]]);
if(m==="array-from-throw")Array.from=function(){events.push("array-from-throw");throw 53};
var savedDefine=NativeObject.defineProperty;
if(m==="define-second-throw")NativeObject.defineProperty=function(t,k,d){events.push("define:"+k);if(k==="name")throw 53;return savedDefine(t,k,d)};
if(m==="define-mutates-dispatch")NativeObject.defineProperty=function(t,k,d){events.push("define:"+k);root.I="beta";return savedDefine(t,k,d)};
`, 1)
	harness = strings.Replace(harness, `if(created&&m==="invoke-created"){var result=created(7,9);events.push("closure-result:"+wire(result))}`, `if(created&&(m==="invoke-created"||m==="null-scope"||m==="invoke-throw"||m==="invoke-frame-replace"||m==="capture-mutated"||m==="invoke-twice")){if(m==="capture-mutated")root.I="changed";var result=created(7,9);events.push("closure-result:"+wire(result));if(m==="invoke-twice"){result=created.call(subject,11);events.push("closure-result:"+wire(result))}}`, 1)
	return harness
}

func liveClosureSpecs() map[int][]string {
	specs := map[int][]string{}
	for _, id := range []int{10, 82, 137} {
		specs[id] = []string{"normal", "invoke-created", "define-throw", "define-second-throw", "define-mutates-dispatch", "null-scope", "undefined-dispatch", "null-dispatch", "zero-dispatch", "null-registry", "duplicate-registry", "array-from-throw", "read-throw", "store-throw", "store-swaps-frame", "invoke-throw", "invoke-frame-replace", "capture-mutated", "invoke-twice"}
	}
	specs[10] = append(specs[10], "jump-reader-swap")
	return specs
}

func emitLiveClosureFixture(input, reference, out string) error {
	return emitLiveObservedHandlerFixture(input, reference, out, "liveclosures-original.json", liveClosureSpecs(), func(source string) bool { _, ok := vm.CompileLiveClosure(source); return ok }, "Original closure handlers and h helper; controlled realm functions and VM-run stub. Ordinary frame/scope records only, not independent application execution.")
}

func emitLiveObservedHandlerFixture(input, reference, out, filename string, specs map[int][]string, compile func(string) bool, limitation string, equivalent ...func(string, map[string]any, map[string]any) bool) error {
	results, err := matchingOriginalResults(out, equivalent...)
	if err != nil {
		return err
	}
	return emitLiveHandlerFixtureResults(input, reference, out, filename, specs, compile, limitation, results)
}

// Source identity and exact case identities are checked even for an explicitly
// selected runtime profile. Callers must state whether other runtimes agree.
func emitLiveHandlerFixtureResults(input, reference, out, filename string, specs map[int][]string, compile func(string) bool, limitation string, results []json.RawMessage) error {
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	ref, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	script, err := os.ReadFile(filepath.Join(out, "original-calls.js"))
	if err != nil {
		return err
	}
	manifestBytes, err := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil {
		return err
	}
	var manifest map[string]any
	if err = json.Unmarshal(manifestBytes, &manifest); err != nil {
		return err
	}
	if manifest["source_sha256"] != digest(source) || manifest["reference_sha256"] != digest(ref) || manifest["script_sha256"] != digest(script) {
		return fmt.Errorf("handler oracle identity mismatch")
	}
	var original struct {
		Handlers []struct {
			Opcode int
			Source string
		}
	}
	if err = json.Unmarshal(ref, &original); err != nil {
		return err
	}
	byID := map[int][]json.RawMessage{}
	seen := map[string]bool{}
	expected := map[string]bool{}
	for id, modes := range specs {
		for _, mode := range modes {
			expected[fmt.Sprintf("%d/%s", id, mode)] = true
		}
	}
	for _, result := range results {
		var id struct {
			Opcode      int
			Mode, Error string
		}
		if err = json.Unmarshal(result, &id); err != nil {
			return err
		}
		key := fmt.Sprintf("%d/%s", id.Opcode, id.Mode)
		if !expected[key] || seen[key] || id.Error == "string:fixture-underflow" {
			return fmt.Errorf("invalid handler case %s", key)
		}
		seen[key] = true
		byID[id.Opcode] = append(byID[id.Opcode], result)
	}
	if len(results) != len(expected) || len(byID) != len(specs) {
		return fmt.Errorf("incomplete handler observations")
	}
	fixtures := []map[string]any{}
	for _, handler := range original.Handlers {
		cases, ok := byID[handler.Opcode]
		if !ok {
			continue
		}
		if !compile(handler.Source) {
			return fmt.Errorf("uncompiled handler source %d", handler.Opcode)
		}
		fixtures = append(fixtures, map[string]any{"opcode": handler.Opcode, "source": handler.Source, "cases": cases})
	}
	if len(fixtures) != len(specs) {
		return fmt.Errorf("missing source-bound handler fixture")
	}
	runtimeHashes := map[string]string{}
	for _, name := range []string{"node.json", "goja.json", "frida.json"} {
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			return err
		}
		runtimeHashes[name] = digest(b)
	}
	return writeJSON(filepath.Join("vm/testdata", filename), map[string]any{"source_sha256": digest(source), "reference_sha256": digest(ref), "script_sha256": digest(script), "runtime_sha256": runtimeHashes, "original_runtimes": []string{"Node", "goja", "Frida QJS (non-strict Function context)"}, "handlers": fixtures, "limitation": limitation})
}
