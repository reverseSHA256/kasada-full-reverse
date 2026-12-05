package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestLiveLayoutOriginalHandlers(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	source, err := os.ReadFile("evidence/2026-10-22/fp-current/baseline/ips.js")
	if os.IsNotExist(err) {
		t.Skip("current delivery unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("evidence/2026-10-22/fp-current/decoder/extraction.json")
	if err != nil {
		t.Fatal(err)
	}
	var extraction struct{ Handlers []string }
	if err := json.Unmarshal(raw, &extraction); err != nil {
		t.Fatal(err)
	}
	layout, err := vm.DeriveLiveVMLayout(string(source), extraction.Handlers)
	if err != nil {
		t.Fatal(err)
	}
	byCanonical := map[string]string{}
	for _, handler := range extraction.Handlers {
		canonical, err := layout.Project(handler)
		if err != nil {
			t.Fatal(err)
		}
		byCanonical[canonical] = handler
	}
	out := os.Getenv("LIVE_LAYOUT_ORIGINAL_EVIDENCE")
	if out == "" {
		out = t.TempDir()
	}
	if err := os.MkdirAll(out, 0700); err != nil {
		t.Fatal(err)
	}
	for _, category := range []struct{ name, harness, field string }{
		{"calls", liveCallsHarness, "mode"}, {"closures", liveClosureHarness(), "mode"}, {"control", liveControlHarness, "scenario"},
		{"effects", liveEffectHarness, "mode"},
	} {
		t.Run(category.name, func(t *testing.T) {
			reference, err := os.ReadFile("vm/testdata/live" + category.name + "-original.json")
			if err != nil {
				t.Fatal(err)
			}
			var fixture struct {
				Handlers []struct {
					Opcode        int
					Source        string
					InputSequence string `json:"input_sequence"`
					Cases         []map[string]any
				}
			}
			if err := json.Unmarshal(reference, &fixture); err != nil {
				t.Fatal(err)
			}
			harness := category.harness
			if category.name == "control" {
				keys := []string{}
				for _, key := range []string{"$", "a", "o", "i"} {
					keys = append(keys, layout.OriginalKey(key))
				}
				encoded, _ := json.Marshal(keys)
				// This is fixture serialization of actual record keys. It is not
				// a change to an executed original handler/helper.
				harness = strings.Replace(harness, `["$","a","o","i"]`, string(encoded), 1)
			}
			// Change only the declared fixture's record layout; handlers and
			// helpers appended below retain their original bytes.
			harness, err = layout.OriginalSource(harness + "})()")
			if err != nil {
				t.Fatal(err)
			}
			harness = strings.TrimSuffix(harness, "})()")
			var script strings.Builder
			script.WriteString(harness)
			for _, name := range []string{"f", "j", "D", "h"} {
				helper, err := liveControlHelper(string(source), name)
				if err != nil {
					t.Fatal(err)
				}
				script.WriteString(helper + "\n")
			}
			sources := map[int]string{}
			sequences := map[int]string{}
			count := 0
			for _, handler := range fixture.Handlers {
				original, ok := byCanonical[handler.Source]
				if !ok {
					continue
				}
				sources[handler.Opcode] = original
				sequences[handler.Opcode] = handler.InputSequence
				fmt.Fprintf(&script, "pool[%d]=(%s);\n", handler.Opcode, original)
				for _, c := range handler.Cases {
					if category.name == "effects" {
						fmt.Fprintf(&script, "run(%d,%q,%q);\n", handler.Opcode, handler.InputSequence, c[category.field])
					} else {
						fmt.Fprintf(&script, "run(%d,%q);\n", handler.Opcode, c[category.field])
					}
					count++
				}
			}
			if len(sources) < 2 || count < 20 {
				t.Fatal("insufficient original-handler controls")
			}
			script.WriteString(`console.log(JSON.stringify({results:results}));})();`)
			path := filepath.Join(out, category.name+".js")
			if err := os.WriteFile(path, []byte(script.String()), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			result, err := exec.CommandContext(ctx, "node", path).Output()
			if err != nil {
				if failure, ok := err.(*exec.ExitError); ok {
					_ = os.WriteFile(filepath.Join(out, category.name+".stderr"), failure.Stderr, 0600)
				}
				t.Fatalf("original %s failed: %v", category.name, err)
			}
			var observed struct{ Results []map[string]any }
			if err := json.Unmarshal(result, &observed); err != nil {
				t.Fatal(err)
			}
			if len(observed.Results) != count {
				t.Fatal("incomplete original observations")
			}
			if err := writeJSON(filepath.Join(out, category.name+".json"), map[string]any{
				"source_sha256": digest(source), "script_sha256": digest([]byte(script.String())),
				"original_sources": sources, "input_sequences": sequences, "results": observed.Results, "layout": layout.Fields(),
				"scope": "Unmodified current handlers and f/h/j/D helpers with separately declared record layouts and controlled original-case host boundaries. No bytecode/browser/server acceptance.",
			}); err != nil {
				t.Fatal(err)
			}
			t.Logf("original %s: %d handlers, %d cases", category.name, len(sources), count)
		})
	}
}
