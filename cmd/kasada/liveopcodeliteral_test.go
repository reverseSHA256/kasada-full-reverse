package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/dop251/goja"
	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type opcodeLiteralResult struct {
	Events []string `json:"events"`
	Output string   `json:"output"`
	Thrown string   `json:"thrown"`
	PC     string   `json:"pc"`
	Keys   []string `json:"keys"`
	Label  string   `json:"label"`
	Value  string   `json:"value"`
	Scope  bool     `json:"scope"`
}

func TestLiveAllIPSLiteralOriginalEffects(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	type target struct {
		source    string
		layout    *vm.LiveVMLayout
		kind, key string
	}
	targets := map[string]target{}
	liveOpcodeAllIPSOriginalSources(t, func(source string, layout *vm.LiveVMLayout) {
		plan, ok := compileLiveOpcodePlan(source, layout)
		if !ok {
			t.Fatalf("unmapped source %s", source)
		}
		d := plan.Description()
		kind := ""
		if len(d.Operations) == 1 && d.Operations[0] == "prop_get_literal" {
			kind = "property"
		}
		if len(d.Operations) == 1 && strings.HasPrefix(d.Operations[0], "jump;") && strings.HasSuffix(d.Operations[0], "_record") {
			kind = "record"
		}
		if kind == "" {
			return
		}
		canonical := source
		if layout != nil {
			var err error
			canonical, err = layout.Project(source)
			if err != nil {
				t.Fatal(err)
			}
		}
		instruction := liveOpcodeInstructionMapping(source, canonical, d)
		if instruction == nil || len(instruction.StringLiterals) != 1 {
			t.Fatalf("literal identity missing for %s", source)
		}
		targets[source] = target{source, layout, kind, instruction.StringLiterals[0]}
	})
	ordered := []string{}
	for source := range targets {
		ordered = append(ordered, source)
	}
	sort.Strings(ordered)
	var script strings.Builder
	script.WriteString(`function observe(h,c,mode,fault){var events=[],output="",thrown="",keys=[],label="",value="",identity=false,steps=0,pos=0,frame=[4],state={},scope={};state[c.regs]=frame;
 function event(s){events.push(s);if(++steps===fault)throw "effect-fault"}
 var base=new Proxy({},{get:function(t,k){event("get:"+String(k));if(String(k)!==c.key)throw "wrong-key";if(mode==="get-throw")throw "getter-fault";return mode==="absent"?undefined:37}});
 function read(){event("read:value");return c.kind==="property"?base:(pos++===0?91:"payload")}
 try{h(state,read,function(n,v){event("store");if(c.kind==="property")output=String(v);else{keys=Object.keys(v);label=v.l;value=String(v[c.entry]);identity=v[c.parent]===scope}},function(){event("scope");return scope},[],[])}catch(e){thrown=String(e)}
 return {events:events,output:output,thrown:thrown,pc:String(frame[0]),keys:keys,label:label,value:value,scope:identity};}var results=[];`)
	goResults := []opcodeLiteralResult{}
	for _, source := range ordered {
		target := targets[source]
		plan, _ := compileLiveOpcodePlan(source, target.layout)
		regs, entry, parent := "R", "X", "O"
		if target.layout != nil {
			regs = target.layout.OriginalKey(regs)
			entry = target.layout.OriginalKey(entry)
			parent = target.layout.OriginalKey(parent)
		}
		config, _ := json.Marshal(map[string]string{"regs": regs, "entry": entry, "parent": parent, "key": target.key, "kind": target.kind})
		modes := []string{"normal"}
		if target.kind == "property" {
			modes = []string{"present", "absent", "get-throw"}
		}
		for _, mode := range modes {
			for fault := 0; fault <= 5; fault++ {
				result := opcodeLiteralResult{Events: []string{}, Keys: []string{}}
				steps, pos := 0, 0
				event := func(s string) error {
					result.Events = append(result.Events, s)
					steps++
					if steps == fault {
						return &vm.LiveThrown{Value: vm.LivePrimitive(vm.String("effect-fault"))}
					}
					return nil
				}
				realm, err := vm.NewLiveCoreRealm()
				if err != nil {
					t.Fatal(err)
				}
				h := realm.HandlerIO()
				scope := &vm.LiveScope{}
				scopeHost, err := vm.NewLiveOrdinaryObject(vm.LivePrimitive(vm.Null()), realm.Coercion)
				if err != nil {
					t.Fatal(err)
				}
				frame := &vm.LiveControlFrame{PC: vm.LivePrimitive(vm.Number(4)), Scope: scope}
				state := &vm.LiveControlState{Frame: frame}
				base := &opcodePrimitiveObject{get: func(key vm.LiveValue) (vm.LiveValue, error) {
					if err := event("get:" + key.Primitive.Str); err != nil {
						return vm.LiveValue{}, err
					}
					if key.Primitive.Str != target.key {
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
				h.Read = func(kind string) (vm.LiveValue, error) {
					if err := event("read:" + kind); err != nil {
						return vm.LiveValue{}, err
					}
					if target.kind == "property" {
						return vm.LiveValue{Object: base}, nil
					}
					pos++
					if pos == 1 {
						return vm.LivePrimitive(vm.Number(91)), nil
					}
					return vm.LivePrimitive(vm.String("payload")), nil
				}
				h.Scope = func() (*vm.LiveScope, error) {
					if err := event("scope"); err != nil {
						return nil, err
					}
					return scope, nil
				}
				h.Closures = &vm.LiveClosureRuntime{ScopeValue: func(got *vm.LiveScope) vm.LiveValue {
					if got != scope {
						t.Fatal("scope identity changed")
					}
					return vm.LiveValue{Object: scopeHost}
				}}
				h.Store = func(value vm.LiveValue) error {
					if err := event("store"); err != nil {
						return err
					}
					if target.kind == "property" {
						result.Output = value.Primitive.Source()
						return nil
					}
					object, ok := value.Object.(*vm.LiveOrdinaryObject)
					if !ok {
						return fmt.Errorf("literal is not ordinary object")
					}
					keys, err := object.OrdinaryOwnKeys()
					if err != nil {
						return err
					}
					for _, key := range keys {
						result.Keys = append(result.Keys, key.Primitive.Str)
					}
					l, err := object.Get(vm.LivePrimitive(vm.String("l")))
					if err != nil {
						return err
					}
					v, err := object.Get(vm.LivePrimitive(vm.String(entry)))
					if err != nil {
						return err
					}
					s, err := object.Get(vm.LivePrimitive(vm.String(parent)))
					if err != nil {
						return err
					}
					result.Label = l.Primitive.Str
					result.Value = v.Primitive.Str
					result.Scope = s.Object == scopeHost
					return nil
				}
				_, err = plan.Execute(h, state, [4]vm.LiveValue{})
				if err != nil {
					if e, ok := err.(*vm.LiveThrown); ok {
						result.Thrown = e.Value.Primitive.Str
					} else {
						result.Thrown = "Go error:" + err.Error()
					}
				}
				result.PC = frame.PC.Primitive.Source()
				goResults = append(goResults, result)
				fmt.Fprintf(&script, "results.push(observe((%s),%s,%q,%d));\n", source, config, mode, fault)
			}
		}
	}
	engine := goja.New()
	v, err := engine.RunString(script.String() + "JSON.stringify(results)")
	if err != nil {
		t.Fatal(err)
	}
	check := func(raw []byte) {
		t.Helper()
		var original []opcodeLiteralResult
		if err := json.Unmarshal(raw, &original); err != nil {
			t.Fatal(err)
		}
		if len(original) != len(goResults) {
			t.Fatal("incomplete observations")
		}
		for i, want := range original {
			if !reflect.DeepEqual(want, goResults[i]) {
				t.Fatalf("case %d Go %+v\noriginal %+v", i, goResults[i], want)
			}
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
		t.Fatal("Node/goja differ")
	}
	if dir := os.Getenv("LIVE_OPCODE_LITERAL_EVIDENCE"); dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for name, raw := range map[string][]byte{"originals.js": []byte(nodeScript), "node.json": nodeRaw, "goja.json": []byte(v.String())} {
			if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := writeJSON(filepath.Join(dir, "manifest.json"), map[string]any{"original_handler_sources": len(ordered), "cases_per_engine": len(goResults), "script_sha256": digest([]byte(nodeScript)), "basis": "unmodified original raw handler sources; original record layouts; Go Execute; property keys, reader/scope/store order, record field order/identity, PC mutation and abrupt prefixes"}); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d original literal property/record sources, %d cases per engine", len(ordered), len(goResults))
}
