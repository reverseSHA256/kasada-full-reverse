package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

func matchingOriginalResults(out string, equivalent ...func(string, map[string]any, map[string]any) bool) ([]json.RawMessage, error) {
	var baseline []json.RawMessage
	for _, name := range []string{"node.json", "goja.json", "frida.json"} {
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			return nil, err
		}
		var report struct{ Results []json.RawMessage }
		if err = json.Unmarshal(b, &report); err != nil {
			return nil, err
		}
		if baseline == nil {
			baseline = report.Results
			continue
		}
		if len(baseline) != len(report.Results) {
			return nil, fmt.Errorf("original runtime %s result count mismatch", name)
		}
		for i, r := range report.Results {
			var a, b any
			if err = json.Unmarshal(r, &a); err != nil {
				return nil, err
			}
			if err = json.Unmarshal(baseline[i], &b); err != nil {
				return nil, err
			}
			aa, err := json.Marshal(a)
			if err != nil {
				return nil, err
			}
			bb, err := json.Marshal(b)
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(aa, bb) {
				if len(equivalent) == 1 {
					observed, okA := a.(map[string]any)
					baseline, okB := b.(map[string]any)
					if okA && okB && equivalent[0](name, baseline, observed) {
						continue
					}
				}
				return nil, fmt.Errorf("original runtime %s case %d disagrees", name, i)
			}
		}
	}
	if len(baseline) == 0 {
		return nil, fmt.Errorf("empty original reports")
	}
	return baseline, nil
}

func emitLiveControlFixture(reference, out string) error {
	results, err := matchingOriginalResults(out)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(reference)
	if err != nil {
		return err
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
	byID := map[int][]json.RawMessage{}
	seen := map[string]bool{}
	for _, r := range results {
		var id struct {
			Opcode   int
			Scenario string
			Error    any
		}
		if err = json.Unmarshal(r, &id); err != nil {
			return err
		}
		key := fmt.Sprintf("%d/%s", id.Opcode, id.Scenario)
		if seen[key] {
			return fmt.Errorf("duplicate control case %s", key)
		}
		seen[key] = true
		if id.Error == "string:fixture-underflow" {
			return fmt.Errorf("fixture underflow %s", key)
		}
		byID[id.Opcode] = append(byID[id.Opcode], r)
	}
	fixtures := []map[string]any{}
	for _, h := range original.Handlers {
		if cases, ok := byID[h.Opcode]; ok {
			fixtures = append(fixtures, map[string]any{"opcode": h.Opcode, "source": h.Source, "cases": cases})
			delete(byID, h.Opcode)
		}
	}
	if len(byID) > 0 {
		return fmt.Errorf("control results contain missing handler sources")
	}
	return writeJSON("vm/testdata/livecontrol-original.json", map[string]any{"reference_sha256": digest(b), "original_runtimes": []string{"Node", "goja", "Frida QJS"}, "handlers": fixtures, "limitation": "Controlled plain frame/scope records and original helpers. Does not establish arbitrary replaced frame objects or browser behavior."})
}
