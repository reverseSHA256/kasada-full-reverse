package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dop251/goja"
)

func TestLiveOpcodeAuditDetectsBoundaryAndRejectsMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(path, []byte(strings.Repeat(" ", 65530)+`{"handlers":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if found, err := liveOpcodeAuditCandidates(path); err != nil || !found {
		t.Fatalf("split key not found: %v %v", found, err)
	}
	for _, raw := range []string{`{"handlers":185}`, `{"entries":[{"source":"not a handler"}]}`, `[1,2,3]`} {
		if sources, _ := liveOpcodeAuditSources([]byte(raw)); len(sources) > 0 {
			t.Fatal("non-pool metadata was treated as opcodes")
		}
	}
}

func TestLiveOpcodeWrapper904OriginalTags(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	raw, err := os.ReadFile("evidence/2026-10-19/src904/p-904.js")
	if os.IsNotExist(err) {
		t.Skip("wrapper unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	start := strings.Index(source, "var U=function(")
	if start < 0 {
		t.Fatal("original reader absent")
	}
	start += len("var U=")
	end := strings.Index(source[start:], ";var g=[")
	if end < 0 {
		t.Fatal("reader boundary absent")
	}
	reader := source[start : start+end]
	tags := regexp.MustCompile(`var g=(\[[0-9,]+\])`).FindStringSubmatch(source)
	if len(tags) != 2 {
		t.Fatal("original tags absent")
	}
	script := `var U=(` + reader + `),g=` + tags[1] + `;var cases=[[46,3,0],[26,1072693248,0],[22],[24],[20],[50],[15],[64]],results=[];for(var words of cases){var regs=[0];regs[2]="register2";var v=U(words,regs,g,{W:function(l,o){return "ABC".slice(o,o+l)}});results.push([String(v),regs[0]])}JSON.stringify(results);`
	engine := goja.New()
	value, err := engine.RunString(script)
	if err != nil {
		t.Fatal(err)
	}
	expected := `[["ABC",3],["1",3],["true",1],["false",1],["null",1],["undefined",1],["7",1],["register2",1]]`
	if value.String() != expected {
		t.Fatalf("original reader tags differ: %s", value.String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "-")
	cmd.Stdin = strings.NewReader(script + `console.log(JSON.stringify(results));`)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != expected {
		t.Fatalf("Node tags differ: %s", out)
	}
}

func TestLiveOpcodeWrapper904AndAllPJSReadings(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	raw, err := os.ReadFile("source/handlers.json")
	if err != nil {
		t.Fatal(err)
	}
	var reference []string
	if err = json.Unmarshal(raw, &reference); err != nil {
		t.Fatal(err)
	}
	for opcode := range reference {
		if liveOpcodePJSReading(opcode) == "" {
			t.Fatalf("opcode %d has no reading", opcode)
		}
	}
	if _, err := os.Stat("evidence/2026-10-19/src904/p-904.js"); os.IsNotExist(err) {
		t.Skip("captured wrapper unavailable")
	}
	entries, err := liveOpcodeReadWrapperVariant("evidence/2026-10-19/src904/p-904.js", reference)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 86 {
		t.Fatalf("wrapper has %d handlers, want 86", len(entries))
	}
	for _, entry := range entries {
		if entry.Name == "" || entry.Reading == "" || entry.SHA256 != digest([]byte(entry.Source)) {
			t.Fatalf("wrapper slot %d lost its mapping/source", entry.Slot)
		}
	}
}
