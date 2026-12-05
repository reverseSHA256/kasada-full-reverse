package main

// Instead of discovering one missing realm builtin per run, harvest every
// identifier-like string operand from the ORIGINAL 904 trace and report which
// of them the Go realm does not expose on the objects the program reaches.
// This is a worklist, not a claim: a name may be a data key rather than a
// builtin, and presence is not correctness.
import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

var live904Identifier = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]{0,40}$`)

func missingLive904Builtins(reference, out, scenario string) error {
	b, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	var trace struct {
		Log [][]json.RawMessage `json:"log"`
	}
	if err = json.Unmarshal(b, &trace); err != nil {
		return err
	}
	// These are wire labels the trace uses for non-string values, not program
	// strings, so they must not be mistaken for identifiers.
	wireLabels := map[string]bool{"object": true, "undefined": true, "symbol": true, "other": true, "str": true}
	seen := map[string]int{}
	for _, entry := range trace.Log {
		if len(entry) < 4 {
			continue
		}
		var reads [][]any
		if err = json.Unmarshal(entry[3], &reads); err != nil {
			continue
		}
		for _, read := range reads {
			if len(read) != 2 {
				continue
			}
			text, ok := read[1].(string)
			if !ok || !live904Identifier.MatchString(text) || wireLabels[text] {
				continue
			}
			seen[text]++
		}
	}
	r, err := vm.NewLiveCoreRealm()
	if err != nil {
		return err
	}
	if err = r.Global.Set(vm.LivePrimitive(vm.String("window")), vm.LiveValue{Object: r.Global}); err != nil {
		return err
	}
	// The harvest must look at the SAME realm the run uses, or it reports
	// fixture-provided globals as missing.
	if scenario == "fingerprint" {
		if _, err = installLive904Fixtures(r); err != nil {
			return err
		}
	}
	targets := []struct {
		name   string
		object vm.LiveObject
	}{
		{"global", r.Global},
		{"Math", r.Math},
		{"String.prototype", r.StringPrototype},
		{"Array.prototype", r.ArrayPrototype},
		{"Object.prototype", r.ObjectPrototype},
		{"RegExp.prototype", r.RegExpPrototype},
		{"JSON", r.JSON},
		{"Function.prototype", r.FunctionPrototype},
		{"Promise.prototype", r.PromisePrototype},
		{"Number.prototype", r.NumberPrototype},
	}
	present := map[string][]string{}
	for _, name := range sortedKeys(seen) {
		for _, target := range targets {
			if target.object == nil {
				continue
			}
			has, err := target.object.Has(vm.LivePrimitive(vm.String(name)))
			if err != nil {
				continue
			}
			if has {
				present[name] = append(present[name], target.name)
			}
		}
	}
	type row struct {
		Name  string   `json:"name"`
		Reads int      `json:"reads"`
		On    []string `json:"present_on,omitempty"`
	}
	found, missing := []row{}, []row{}
	for _, name := range sortedKeys(seen) {
		item := row{Name: name, Reads: seen[name], On: present[name]}
		if len(present[name]) == 0 {
			missing = append(missing, item)
		} else {
			found = append(found, item)
		}
	}
	sort.Slice(missing, func(i, j int) bool {
		if missing[i].Reads != missing[j].Reads {
			return missing[i].Reads > missing[j].Reads
		}
		return missing[i].Name < missing[j].Name
	})
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	fmt.Printf("904 identifier operands: %d distinct; present in Go realm: %d; absent: %d\n",
		len(seen), len(found), len(missing))
	return writeJSON(filepath.Join(out, "missing-builtins-904.json"), map[string]any{
		"reference": reference, "reference_sha256": digest(b),
		"scenario": scenario, "distinct_identifiers": len(seen), "present": found, "absent": missing,
		"limitation": "Identifier-like string operands from one bounded original trace. A name may be an " +
			"application data key rather than a realm builtin, and being present is not being correct.",
	})
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
