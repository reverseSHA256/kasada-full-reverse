package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func equalCallFields(a, b map[string]any, exclude ...string) bool {
	skip := map[string]bool{}
	for _, key := range exclude {
		skip[key] = true
	}
	left, right := map[string]any{}, map[string]any{}
	for k, v := range a {
		if !skip[k] {
			left[k] = v
		}
	}
	for k, v := range b {
		if !skip[k] {
			right[k] = v
		}
	}
	return reflect.DeepEqual(left, right)
}

// A labelled exception is a precise pair of observations, never permission to
// ignore a case. Both sides and every remaining field must match. In particular
// enumeration differences permit only the recorded trap schedules; they cannot
// hide a changed result, frame, exception, or extra field.
func liveCallRuntimeDifference(runtime string, baseline, observed map[string]any) (map[string]any, error) {
	var nodeFields, runtimeFields map[string]any
	reason := ""
	stringsOf := func(values ...string) []any {
		out := make([]any, len(values))
		for i, s := range values {
			out[i] = s
		}
		return out
	}
	if baseline["opcode"] == float64(52) && (runtime == "goja.json" || runtime == "frida-function-constructor.json") {
		reason = "Proxy enumeration output agrees; these exact observable trap schedules differ by runtime"
		switch baseline["mode"] {
		case "normal":
			nodeEvents := stringsOf("read:value", "own-keys", "get-prototype", "descriptor:2", "descriptor:b", "descriptor:a", "descriptor:inherited", "get-prototype", "store:object")
			runtimeEvents := stringsOf("read:value", "own-keys", "descriptor:2", "descriptor:b", "descriptor:a", "get-prototype", "store:object")
			if runtime == "frida-function-constructor.json" {
				runtimeEvents = stringsOf("read:value", "own-keys", "descriptor:2", "descriptor:b", "descriptor:a", "descriptor:2", "descriptor:b", "descriptor:a", "get-prototype", "get-prototype", "store:object")
			}
			nodeFields = map[string]any{"events": nodeEvents}
			runtimeFields = map[string]any{"events": runtimeEvents}
		case "descriptor-throw":
			nodeFields = map[string]any{"events": stringsOf("read:value", "own-keys", "get-prototype", "descriptor:2")}
			runtimeFields = map[string]any{"events": stringsOf("read:value", "own-keys", "descriptor:2")}
		}
	}
	if runtime == "goja.json" && baseline["opcode"] == float64(103) && baseline["mode"] == "normal" {
		reason = "goja Proxy constructor instanceof path throws TypeError; Node and non-strict QJS agree"
		nodeFields = map[string]any{
			"events":  stringsOf("read:register", "read:register", "get:constructor:Symbol(Symbol.hasInstance)", "get:constructor:prototype", "store:boolean:true"),
			"outputs": stringsOf("boolean:true"), "output_details": []any{nil}, "error": "",
		}
		runtimeFields = map[string]any{
			"events":  stringsOf("read:register", "read:register", "get:constructor:Symbol(Symbol.hasInstance)", "get:constructor:Symbol(Symbol.toPrimitive)", "get:constructor:toString"),
			"outputs": []any{}, "output_details": []any{}, "error": "error:TypeError",
		}
	}
	fields := make([]string, 0, len(nodeFields))
	for key, value := range nodeFields {
		gotNode, nodePresent := baseline[key]
		gotRuntime, runtimePresent := observed[key]
		if !nodePresent || !runtimePresent || !reflect.DeepEqual(gotNode, value) || !reflect.DeepEqual(gotRuntime, runtimeFields[key]) {
			return nil, fmt.Errorf("unaccounted %s field %s for call %v/%v", runtime, key, baseline["opcode"], baseline["mode"])
		}
		fields = append(fields, key)
	}
	if len(fields) == 0 || !equalCallFields(baseline, observed, fields...) {
		return nil, fmt.Errorf("unaccounted runtime disagreement: %s call %v/%v", runtime, baseline["opcode"], baseline["mode"])
	}
	sort.Strings(fields)
	return map[string]any{"runtime": runtime, "opcode": baseline["opcode"], "mode": baseline["mode"], "reason": reason, "changed_fields": fields, "baseline_fields": nodeFields, "observed_fields": runtimeFields}, nil
}

func emitLiveCallFixture(input, reference, out string) error {
	b, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	source, err := os.ReadFile(input)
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
	if manifest["reference_sha256"] != digest(b) || manifest["source_sha256"] != digest(source) {
		return fmt.Errorf("call oracle input identity mismatch")
	}
	script, err := os.ReadFile(filepath.Join(out, "original-calls.js"))
	if err != nil {
		return err
	}
	if manifest["script_sha256"] != digest(script) {
		return fmt.Errorf("call oracle script digest mismatch")
	}
	var original struct {
		Handlers []struct {
			Opcode int
			Source string
		}
	}
	if err = json.Unmarshal(b, &original); err != nil {
		return err
	}
	var baseline []map[string]any
	differences := []map[string]any{}
	runtimeHashes := map[string]string{}
	for _, name := range []string{"node.json", "goja.json", "frida-function-constructor.json"} {
		data, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			return err
		}
		runtimeHashes[name] = digest(data)
		var report struct{ Results []map[string]any }
		if err = json.Unmarshal(data, &report); err != nil {
			return err
		}
		if baseline == nil {
			baseline = report.Results
			continue
		}
		if len(report.Results) != len(baseline) {
			return fmt.Errorf("call runtime count mismatch: %s", name)
		}
		for i, got := range report.Results {
			want := baseline[i]
			a, _ := json.Marshal(got)
			b, _ := json.Marshal(want)
			if bytes.Equal(a, b) {
				continue
			}
			if got["opcode"] != want["opcode"] || got["mode"] != want["mode"] {
				return fmt.Errorf("call oracle identity disagreement %s case %d", name, i)
			}
			difference, err := liveCallRuntimeDifference(name, want, got)
			if err != nil {
				return fmt.Errorf("case %d: %w", i, err)
			}
			differences = append(differences, difference)
		}
	}
	if len(baseline) != 75 {
		return fmt.Errorf("expected 75 original call observations, got %d", len(baseline))
	}
	byID := map[int][]map[string]any{}
	seen := map[string]bool{}
	for _, r := range baseline {
		id, ok := r["opcode"].(float64)
		if !ok {
			return fmt.Errorf("missing call opcode")
		}
		mode, ok := r["mode"].(string)
		if !ok {
			return fmt.Errorf("missing call mode")
		}
		key := fmt.Sprintf("%d/%s", int(id), mode)
		if seen[key] {
			return fmt.Errorf("duplicate call case %s", key)
		}
		seen[key] = true
		if r["error"] == "string:fixture-underflow" {
			return fmt.Errorf("call fixture underflow %s", key)
		}
		byID[int(id)] = append(byID[int(id)], r)
	}
	fixtures := []map[string]any{}
	bundle := strings.Builder{}
	covered := 0
	sourceIDs := map[int]bool{}
	for _, h := range original.Handlers {
		cases, ok := byID[h.Opcode]
		if !ok {
			continue
		}
		sourceIDs[h.Opcode] = true
		fmt.Fprintf(&bundle, "exports.h%d=(%s);\n", h.Opcode, h.Source)
		if _, ok := vm.CompileLiveCalls(h.Source); ok {
			fixtures = append(fixtures, map[string]any{"opcode": h.Opcode, "source": h.Source, "cases": cases})
			covered += len(cases)
		}
	}
	if len(sourceIDs) != len(byID) {
		return fmt.Errorf("call oracle references an absent original handler")
	}
	if err = os.MkdirAll(filepath.Join(out, "handlers"), 0700); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "handlers", "index.js"), []byte(bundle.String()), 0600); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "runtime-comparison.json"), map[string]any{"cases": len(baseline), "handler_slots": len(byID), "runtime_sha256": runtimeHashes, "labelled_differences": differences, "compiled_handler_slots": len(fixtures), "compiled_cases": covered, "limitation": "Earlier Frida session report inherited strict mode and is not used as the original-handler oracle. Function-constructor QJS preserves the original non-strict generated context. Enumeration remains runtime-specific."}); err != nil {
		return err
	}
	compiledDifferences := []map[string]any{}
	for _, d := range differences {
		for _, fixture := range fixtures {
			if d["opcode"] == float64(fixture["opcode"].(int)) {
				compiledDifferences = append(compiledDifferences, d)
				break
			}
		}
	}
	return writeJSON("vm/testdata/livecalls-original.json", map[string]any{"reference_sha256": digest(b), "script_sha256": digest(script), "original_runtimes": []string{"Node", "goja", "Frida QJS (non-strict Function context)"}, "runtime_sha256": runtimeHashes, "runtime_exceptions": compiledDifferences, "expected_results_runtime": "Node (agrees with non-strict Frida QJS for these compiled cases)", "handlers": fixtures, "limitation": "Source-bound plans with controlled pure-Go callable/property/constructor hosts; goja disagrees on 103/normal as recorded in runtime_exceptions. Not complete browser APIs or independent application execution."})
}
