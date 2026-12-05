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
	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestLiveOpcodeGeoTrackOriginalEffects(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	raw, err := os.ReadFile("evidence/2026-10-21/sso-live-vm/reference-go/extraction.json")
	if os.IsNotExist(err) {
		t.Skip("alternate ips capture unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	var dump struct{ Handlers []string }
	if err = json.Unmarshal(raw, &dump); err != nil {
		t.Fatal(err)
	}
	source := ""
	for _, candidate := range dump.Handlers {
		if strings.Contains(candidate, `"navigator.geoTrack"`) {
			if source != "" {
				t.Fatal("duplicate literal handler")
			}
			source = candidate
		}
	}
	plan, ok := vm.CompileLiveHandler(source)
	if !ok {
		t.Fatal("captured navigator.geoTrack literal-read opcode has no source-bound mapping")
	}
	type observed struct {
		Events []string `json:"events"`
		Output string   `json:"output"`
		Thrown string   `json:"thrown"`
	}
	var script strings.Builder
	script.WriteString(`function observe(handler,mode,fault){var events=[],output="",thrown="",steps=0;function event(s){events.push(s);if(++steps===fault)throw "effect-fault"}var object=new Proxy({},{get:function(t,k){event("get:"+String(k));if(k!=="navigator.geoTrack")throw "wrong-key";if(mode==="get-throw")throw "getter-fault";return mode==="absent"?undefined:37}});try{handler({},function(){event("read:value");return object},function(n,v){event("store");output=String(v)},null,[],[])}catch(e){thrown=String(e)}return {events:events,output:output,thrown:thrown}};var results=[];`)
	goResults := []observed{}
	for _, mode := range []string{"present", "absent", "get-throw"} {
		for fault := 0; fault <= 4; fault++ {
			result := observed{Events: []string{}}
			steps := 0
			event := func(s string) error {
				result.Events = append(result.Events, s)
				steps++
				if steps == fault {
					return &vm.LiveThrown{Value: vm.LivePrimitive(vm.String("effect-fault"))}
				}
				return nil
			}
			object := &opcodePrimitiveObject{get: func(key vm.LiveValue) (vm.LiveValue, error) {
				if err := event("get:" + key.Primitive.Str); err != nil {
					return vm.LiveValue{}, err
				}
				if key.Primitive.Str != "navigator.geoTrack" {
					return vm.LiveValue{}, fmt.Errorf("wrong-key")
				}
				if mode == "get-throw" {
					return vm.LiveValue{}, &vm.LiveThrown{Value: vm.LivePrimitive(vm.String("getter-fault"))}
				}
				if mode == "absent" {
					return vm.LivePrimitive(vm.Undefined()), nil
				}
				return vm.LivePrimitive(vm.Number(37)), nil
			}}
			_, err := plan.Execute(vm.LiveHandlerIO{Read: func(kind string) (vm.LiveValue, error) {
				if err := event("read:" + kind); err != nil {
					return vm.LiveValue{}, err
				}
				return vm.LiveValue{Object: object}, nil
			}, Store: func(value vm.LiveValue) error {
				if err := event("store"); err != nil {
					return err
				}
				result.Output = value.Primitive.Source()
				return nil
			}}, nil, [4]vm.LiveValue{})
			if err != nil {
				if thrown, ok := err.(*vm.LiveThrown); ok {
					result.Thrown = thrown.Value.Primitive.Str
				} else {
					result.Thrown = "Go error:" + err.Error()
				}
			}
			goResults = append(goResults, result)
			fmt.Fprintf(&script, "results.push(observe((%s),%q,%d));\n", source, mode, fault)
		}
	}
	engine := goja.New()
	v, err := engine.RunString(script.String() + "JSON.stringify(results)")
	if err != nil {
		t.Fatal(err)
	}
	check := func(raw []byte) {
		t.Helper()
		var original []observed
		if err := json.Unmarshal(raw, &original); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(original, goResults) {
			t.Fatalf("Go and original literal-property effects differ:\nGo %v\noriginal %v", goResults, original)
		}
	}
	check([]byte(v.String()))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodeScript := script.String() + "console.log(JSON.stringify(results));"
	cmd := exec.CommandContext(ctx, "node", "-")
	cmd.Stdin = strings.NewReader(nodeScript)
	nodeRaw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	check(nodeRaw)
	if strings.TrimSpace(string(nodeRaw)) != v.String() {
		t.Fatal("original engines disagree")
	}
	if dir := os.Getenv("LIVE_OPCODE_MISSING_EVIDENCE"); dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for name, raw := range map[string][]byte{"originals.js": []byte(nodeScript), "node.json": nodeRaw, "goja.json": []byte(v.String())} {
			if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := writeJSON(filepath.Join(dir, "manifest.json"), map[string]any{"source_sha256": digest([]byte(source)), "capture_sha256": digest(raw), "cases_per_engine": len(goResults), "script_sha256": digest([]byte(nodeScript)), "reading": "one literal property key navigator.geoTrack; no dotted-path traversal or call"}); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d original cases per engine", len(goResults))
}
