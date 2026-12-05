package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
)

// This emitter selects an explicit original-runtime baseline and retains every
// other original case as a separate profile. It asserts no cross-runtime
// equivalence and has no field-exclusion/exception mechanism. Production Go
// tests must compare all fields with the named baseline.
func emitLiveProfiledHandlerFixture(input, reference, out, filename string, specs map[int][]string, compile func(string) bool, limitation string) error {
	expected := map[string]bool{}
	for op, modes := range specs {
		for _, mode := range modes {
			expected[fmt.Sprintf("%d/%s", op, mode)] = true
		}
	}
	profiles := map[string][]json.RawMessage{}
	parsed := map[string][]map[string]any{}
	for _, name := range []string{"node.json", "goja.json", "frida.json"} {
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			return err
		}
		var report struct{ Results []json.RawMessage }
		if err = json.Unmarshal(b, &report); err != nil {
			return err
		}
		if len(report.Results) != len(expected) {
			return fmt.Errorf("profile %s case count mismatch", name)
		}
		seen := map[string]bool{}
		for _, raw := range report.Results {
			var id struct {
				Opcode int
				Mode   string
			}
			if err = json.Unmarshal(raw, &id); err != nil {
				return err
			}
			key := fmt.Sprintf("%d/%s", id.Opcode, id.Mode)
			if !expected[key] || seen[key] {
				return fmt.Errorf("profile %s invalid case %s", name, key)
			}
			seen[key] = true
			var value map[string]any
			if err = json.Unmarshal(raw, &value); err != nil {
				return err
			}
			parsed[name] = append(parsed[name], value)
		}
		profiles[name] = report.Results
	}
	if err := emitLiveHandlerFixtureResults(input, reference, out, filename, specs, compile, limitation, profiles["node.json"]); err != nil {
		return err
	}
	differences := []map[string]any{}
	for _, name := range []string{"goja.json", "frida.json"} {
		byID := map[string]map[string]any{}
		for _, c := range parsed[name] {
			byID[fmt.Sprintf("%v/%v", c["opcode"], c["mode"])] = c
		}
		for _, baseline := range parsed["node.json"] {
			observed := byID[fmt.Sprintf("%v/%v", baseline["opcode"], baseline["mode"])]
			if reflect.DeepEqual(baseline, observed) {
				continue
			}
			keys := map[string]bool{}
			for key := range baseline {
				keys[key] = true
			}
			for key := range observed {
				keys[key] = true
			}
			fields := []string{}
			for key := range keys {
				_, baselinePresent := baseline[key]
				_, observedPresent := observed[key]
				if baselinePresent != observedPresent || !reflect.DeepEqual(baseline[key], observed[key]) {
					fields = append(fields, key)
				}
			}
			sort.Strings(fields)
			differences = append(differences, map[string]any{"runtime": name, "opcode": baseline["opcode"], "mode": baseline["mode"], "changed_fields": fields, "baseline": baseline, "observed": observed})
		}
	}
	path := filepath.Join("vm/testdata", filename)
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var fixture map[string]any
	if err = json.Unmarshal(b, &fixture); err != nil {
		return err
	}
	fixture["expected_results_runtime"] = "node.json"
	fixture["runtime_profiles"] = profiles
	fixture["runtime_comparison"] = "Profiles are separate original observations. No equivalence across runtimes is asserted; Go compares every field with the explicit Node baseline."
	if err = writeJSON(path, fixture); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "runtime-comparison.json"), map[string]any{"cases": len(expected), "baseline": "node.json", "runtime_sha256": fixture["runtime_sha256"], "differences": differences, "comparison": fixture["runtime_comparison"]})
}
