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
	"testing"
	"time"

	"github.com/dop251/goja"
	"github.com/dop251/goja/parser"
)

func TestLiveOpcodeAbruptSpliceRequiresFinalThrow(t *testing.T) {
	for _, source := range []string{
		`function(n,e,a){if(e(n)){a(n,e(n))}}`,
		`function(n,e,a){if(e(n)){throw e(n);a(n,e(n))}}`,
		`function(n,e,a){if(e(n))throw e(n)}`,
	} {
		if _, ok := liveOpcodeCompleteAbruptSplice(source); ok {
			t.Fatalf("nonterminal/unbraced throw was completed: %s", source)
		}
	}
	source := `function(n,e,a){if(e(n)){a(n,e(n));throw e(n)}}`
	completed, ok := liveOpcodeCompleteAbruptSplice(source)
	if !ok || !strings.Contains(completed, "throw e(n);return}") {
		t.Fatalf("final throw not completed: %s", completed)
	}
	if _, err := parser.ParseFile(nil, "completed.js", "("+completed+")", 0); err != nil {
		t.Fatal(err)
	}
}

func TestLiveOpcodeAbruptSpliceOriginalEffects(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	raw, err := os.ReadFile("evidence/2026-10-21/sso-live-vm/extraction.json")
	if os.IsNotExist(err) {
		t.Skip("captured live handler pool unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	var dump struct{ Handlers []string }
	if err := json.Unmarshal(raw, &dump); err != nil {
		t.Fatal(err)
	}
	pjsRaw, err := os.ReadFile("source/handlers.json")
	if err != nil {
		t.Fatal(err)
	}
	var pjs []string
	if err := json.Unmarshal(pjsRaw, &pjs); err != nil {
		t.Fatal(err)
	}
	original := dump.Handlers[7]
	completed, ok := liveOpcodeCompleteAbruptSplice(original)
	if !ok {
		t.Fatal("original nested handler not completed")
	}
	out := t.TempDir()
	if err := liveOpcodeReport("nested-original", out, 0, []string{original}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(out, "opcode-map.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report struct{ Entries []liveOpcodeEntry }
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	entry := report.Entries[0]
	if entry.Match != "decomposed-abrupt" || !reflect.DeepEqual(entry.Sequence, []int{28, 56, 0}) {
		t.Fatalf("unexpected nested mapping: %+v", entry)
	}
	mapped := []string{pjs[28], pjs[56], pjs[0]}
	var script strings.Builder
	script.WriteString("var results=[];\n")
	for _, missing := range []bool{false, true} {
		for _, parent := range []bool{false, true} {
			for _, missingKey := range []int{-1, 3} {
				for fault := 0; fault <= 20; fault++ {
					config := fmt.Sprintf("missing=%t,parent=%t,missing_key=%d,fault=%d", missing, parent, missingKey, fault)
					a := liveOpcodeOriginalEffectScript([]string{original}, missing, parent, fault, missingKey)
					b := liveOpcodeOriginalEffectScript(mapped, missing, parent, fault, missingKey)
					c := liveOpcodeOriginalEffectScript([]string{completed}, missing, parent, fault, missingKey)
					fmt.Fprintf(&script, "results.push({config:%q,original:%s,mapped:%s,completed:%s});\n", config, a, b, c)
				}
			}
		}
	}
	engine := goja.New()
	value, err := engine.RunString(script.String() + "JSON.stringify(results)")
	if err != nil {
		t.Fatal(err)
	}
	check := func(data []byte) {
		t.Helper()
		var results []struct{ Config, Original, Mapped, Completed string }
		if err := json.Unmarshal(data, &results); err != nil {
			t.Fatal(err)
		}
		if len(results) != 168 {
			t.Fatalf("incomplete nested comparisons: %d", len(results))
		}
		for _, result := range results {
			if result.Original != result.Mapped || result.Original != result.Completed {
				t.Fatalf("%s:\noriginal %s\nmapped %s\ncompleted %s", result.Config, result.Original, result.Mapped, result.Completed)
			}
		}
	}
	check([]byte(value.String()))
	node, err := exec.LookPath("node")
	if err != nil {
		t.Log("Node unavailable; goja comparisons passed")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodeScript := script.String() + "console.log(JSON.stringify(results));\n"
	cmd := exec.CommandContext(ctx, node, "-")
	cmd.Stdin = strings.NewReader(nodeScript)
	nodeResult, err := cmd.Output()
	if err != nil {
		if failure, ok := err.(*exec.ExitError); ok {
			t.Fatalf("Node: %v: %s", err, failure.Stderr)
		}
		t.Fatal(err)
	}
	check(nodeResult)
	if strings.TrimSpace(string(nodeResult)) != value.String() {
		t.Fatal("Node/goja nested observations differ")
	}
	if dir := os.Getenv("LIVE_OPCODE_ABRUPT_EVIDENCE"); dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string][]byte{"original-comparisons.js": []byte(nodeScript), "node.json": nodeResult, "goja.json": []byte(value.String())} {
			if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := writeJSON(filepath.Join(dir, "manifest.json"), map[string]any{
			"slot": 7, "source_sha256": digest([]byte(original)), "pjs_sequence": entry.Sequence,
			"pjs_handlers_sha256": digest(pjsRaw), "script_sha256": digest([]byte(nodeScript)),
			"cases_per_engine": 168, "engines": []string{"Node", "goja"},
			"compared":    "Original live handler against original p.js sequence AND original live handler against analysis-only completion; all ordered effects identical in both engines.",
			"limitations": "Controlled scope/property objects and operand-read faults; no full bytecode run, browser collection or server acceptance.",
		}); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("168 nested cases per engine; original/p.js and original/completed observations identical")
}
