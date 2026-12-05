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
)

// Only the controlled fixture knows the two record layouts. Both sides execute
// unmodified original handlers; neither normalized text nor Go executor plans
// are used as an execution oracle. Record snapshots use semantic field names.
const liveOpcodeOriginalFixture = `
function observe(handlers,live,c){
 var S=live?{regs:"R",registry:"s",slots:"v",parent:"O",receiver:"_",callee:"T",dispatch:"I",entry:"X",self:"u",pending:["g","j","p"],saved:["a","o","i"]}:
            {regs:"o",registry:"U",slots:"s",parent:"m",receiver:"h",callee:"a",dispatch:"k",entry:"Y",self:"K",pending:["T","P","e"],saved:["r","v","u"]};
 var log=[],ids=new WeakMap(),outputs=[],created,steps=0,pos=0,thrown="",invocations=[];
 function label(v,s){ids.set(v,s);return v}
 function wire(v){if(v===null)return "null";if(v===undefined)return "undefined";if((typeof v==="object"||typeof v==="function")&&ids.has(v))return ids.get(v);return typeof v+":"+String(v)}
 function event(s){log.push(s);if(++steps===c.fault)throw "effect-fault"}
 function watched(t,name){return label(new Proxy(t,{get:function(t,k,r){event("get:"+name+":"+String(k));return Reflect.get(t,k,r)},set:function(t,k,v){event("set:"+name+":"+String(k)+":"+wire(v));return Reflect.set(t,k,v)},has:function(t,k){event("has:"+name+":"+String(k));return Reflect.has(t,k)}}),name)}
 var parent=label({},"parent"),root=label({},"scope"),slotData={},upperData={5:11};
 root[S.slots]=watched(slotData,"slots");root[S.parent]=parent;root[S.dispatch]="alpha";
 parent[S.slots]=watched(c.mode==="missing"?{}:upperData,"parent-slots");parent[S.parent]=null;
 if(c.mode==="root")slotData[5]=11;
 for(var k=0;k<3;k++)root[S.pending[k]]=41+k;
 var regs=[17,root,"old-result"],state={};state[S.regs]=regs;
 var registry=new Map([[123,"alpha"],[456,"beta"]]);state[S.registry]=registry;
 if(c.mode==="null-registry")state[S.registry]=null;
 if(c.mode==="undefined-dispatch")root[S.dispatch]=undefined;
 if(c.mode==="duplicate-registry")state[S.registry]=new Map([[123,"alpha"],[456,"alpha"]]);
 var props={x:7},subject=watched(props,"subject"),args=[],metadata={};
 function native(){"use strict";event("native:"+wire(this)+":"+Array.prototype.map.call(arguments,wire).join(","));if(c.mode==="call-throw")throw "call-fault";return 42}
 var target=label(new Proxy(native,{get:function(t,k,r){event("get:function:"+String(k));if(k==="metadata")return c.mode.indexOf("vm")===0?metadata:undefined;if(k==="apply"&&c.mode==="custom-apply")return function(receiver,a){event("custom-apply:"+wire(this)+":"+wire(receiver)+":"+wire(a));return 43};return Reflect.get(t,k,r)},apply:function(t,r,a){event("proxy-call:"+wire(r));return Reflect.apply(t,r,a)}}),"function");
 metadata[S.entry]=100;metadata[S.parent]=parent;metadata[S.self]=target;metadata[S.dispatch]=123;
 if(c.mode==="vm-foreign")metadata[S.self]=subject;
 if(c.mode==="vm-null-registry")state[S.registry]=null;
 var list=watched(c.mode==="vm-empty"?[]:[31,37],"args");
 if(state[S.registry]){var map=state[S.registry],get=map.get;map.get=function(k){event("map-get:"+wire(k));return get.call(this,k)}}
 function scope(){event("scope");return c.mode==="null-scope"?null:root}
 function read(){event("read:"+pos);if(pos>=args.length)throw "fixture-underflow";return args[pos++]}
 function store(n,v){event("store:"+(typeof v==="function"?"closure":wire(v)));if(typeof v==="function")created=label(v,"closure");outputs.push(Array.isArray(v)?{array_length:v.length}:wire(v))}
 function frameSnapshot(frame){var r=frame[S.regs],s=r[1];return {pc:wire(r[0]),result:wire(r[2]),receiver:s?wire(s[S.receiver]):"undefined",parent:s?wire(s[S.parent]):"undefined",callee:s?wire(s[S.callee]):"undefined",dispatch:s?wire(s[S.dispatch]):"undefined",caller:s?(s[S.regs]===regs?"original":Array.isArray(s[S.regs])?Array.prototype.map.call(s[S.regs],wire):wire(s[S.regs])):"undefined",arguments:r[3]?Array.prototype.map.call(r[3],wire):[],register_arguments:r.slice(4).map(wire)}}
 function makeFrame(){event("make-frame");var f={};f[S.regs]=[0];return f}
 function dispatch(frame){event("dispatch");invocations.push(frameSnapshot(frame));frame[S.regs][2]=42}
 var env=[null,null,makeFrame,dispatch,"metadata",read];
 if(c.kind==="call"){
  for(var p=0;p<c.prefix.length;p++)switch(c.prefix[p]){case "A":args.push(3);break;case "G":args.push(subject,"x");break;case "P":args.push(subject,"x",23);break;case "L":args.push(5);break}
  args.push(7,target,list);
 }else if(c.kind==="closure")args=[100,"named",2].concat(c.jump?[91]:[]);
 else args=[5];
 var savedDefine=Object.defineProperty;
 if(c.mode==="define-first-throw"||c.mode==="define-second-throw")Object.defineProperty=function(t,k,d){event("define:"+k);if(k==="name"||c.mode==="define-first-throw")throw "define-fault";return savedDefine(t,k,d)};
 try{
  for(var i=0;i<handlers.length;i++)handlers[i](state,read,store,scope,[],env);
  if(created&&(c.mode==="invoke"||c.mode==="invoke-twice"||c.mode==="capture-mutated"||c.mode==="null-scope")){
   if(c.mode==="capture-mutated")root[S.dispatch]="changed";
   event("result:"+wire(created.call(subject,7,9)));
   if(c.mode==="invoke-twice")event("result:"+wire(created.call(parent,11)));
  }
 }catch(e){thrown=wire(e)}finally{Object.defineProperty=savedDefine}
 var closure=null;
 if(created){var m=created.metadata,nd=Object.getOwnPropertyDescriptor(created,"name"),ld=Object.getOwnPropertyDescriptor(created,"length");closure={name:created.name,length:created.length,name_descriptor:[nd.writable,nd.enumerable,nd.configurable],length_descriptor:[ld.writable,ld.enumerable,ld.configurable],entry:wire(m[S.entry]),parent:wire(m[S.parent]),self:m[S.self]===created,dispatch:wire(m[S.dispatch])}}
 var saved=null;if(c.kind==="try"&&slotData[5]){saved=S.saved.map(function(k){return wire(slotData[5][k])})}
 return {log:log,reads:pos,thrown:thrown,outputs:outputs,frame:frameSnapshot(state),original_result:wire(regs[2]),props:props.x,closure:closure,invocations:invocations,saved:saved,pending:S.pending.map(function(k){return wire(root[k])})};
}
`

type liveOpcodeOriginalCase struct {
	Slot   int    `json:"slot"`
	Kind   string `json:"kind"`
	Prefix string `json:"prefix"`
	Jump   bool   `json:"jump"`
	Mode   string `json:"mode"`
	Fault  int    `json:"fault"`
}

func TestLiveOpcodeMappedOriginalEffects(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	raw, err := os.ReadFile("evidence/2026-10-21/sso-live-vm/extraction.json")
	if os.IsNotExist(err) {
		t.Skip("captured live handler pool unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	var dump struct{ Handlers []string }
	if err = json.Unmarshal(raw, &dump); err != nil {
		t.Fatal(err)
	}
	pjsRaw, err := os.ReadFile("source/handlers.json")
	if err != nil {
		t.Fatal(err)
	}
	var pjs []string
	if err = json.Unmarshal(pjsRaw, &pjs); err != nil {
		t.Fatal(err)
	}
	specs := []struct {
		slot, opcode int
		kind, prefix string
		jump         bool
		sequence     []int
	}{
		{21, -1, "call", "ALP", false, []int{11, 56, 37, 55}},
		{41, 55, "call", "", false, nil},
		{124, -1, "call", "GALP", false, []int{0, 11, 56, 37, 55}},
		{132, -1, "call", "P", false, []int{37, 55}},
		{149, 59, "closure", "", false, nil},
		{163, -1, "call", "AP", false, []int{11, 37, 55}},
		{171, 34, "try", "", false, nil},
		{176, -1, "closure", "", true, []int{59, 74}},
	}
	out := t.TempDir()
	if err = liveOpcodeReport("original-code-validation", out, 0, dump.Handlers); err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile(filepath.Join(out, "opcode-map.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mapping struct{ Entries []liveOpcodeEntry }
	if err = json.Unmarshal(encoded, &mapping); err != nil {
		t.Fatal(err)
	}
	var script strings.Builder
	script.WriteString(liveOpcodeOriginalFixture)
	script.WriteString("\nvar results=[];\n")
	for _, spec := range specs {
		entry := mapping.Entries[spec.slot]
		if entry.PJSOpcode != spec.opcode || fmt.Sprint(entry.Sequence) != fmt.Sprint(spec.sequence) {
			t.Fatalf("slot %d mapping changed: opcode %d sequence %v", spec.slot, entry.PJSOpcode, entry.Sequence)
		}
		sequence := spec.sequence
		if spec.opcode >= 0 {
			sequence = []int{spec.opcode}
		}
		originals := []string{}
		for _, opcode := range sequence {
			originals = append(originals, "("+pjs[opcode]+")")
		}
		fmt.Fprintf(&script, "var live=[(%s)],reference=[%s];\n", dump.Handlers[spec.slot], strings.Join(originals, ","))
		modes := []string{"native", "root", "missing", "vm", "vm-empty", "vm-foreign", "vm-null-registry", "custom-apply", "call-throw"}
		if spec.kind == "closure" {
			modes = []string{"normal", "invoke", "invoke-twice", "capture-mutated", "null-scope", "null-registry", "undefined-dispatch", "duplicate-registry", "define-first-throw", "define-second-throw"}
		} else if spec.kind == "try" {
			modes = []string{"normal"}
		}
		for _, mode := range modes {
			for fault := 0; fault <= 55; fault++ {
				config, err := json.Marshal(liveOpcodeOriginalCase{spec.slot, spec.kind, spec.prefix, spec.jump, mode, fault})
				if err != nil {
					t.Fatal(err)
				}
				fmt.Fprintf(&script, "var c=%s;results.push({config:c,live:observe(live,true,c),reference:observe(reference,false,c)});\n", config)
			}
		}
	}
	script.WriteString("JSON.stringify(results)")
	nodeScript := strings.TrimSuffix(script.String(), "JSON.stringify(results)") + "console.log(JSON.stringify(results));\n"
	engine := goja.New()
	result, err := engine.RunString(script.String())
	if err != nil {
		t.Fatal(err)
	}
	checkLiveOpcodeOriginalResults(t, []byte(result.String()))
	if dir := os.Getenv("LIVE_OPCODE_EVIDENCE"); dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "original-comparisons.js"), []byte(nodeScript), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "goja.json"), []byte(result.String()), 0600); err != nil {
			t.Fatal(err)
		}
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Log("Node unavailable; goja comparisons passed")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-")
	cmd.Stdin = strings.NewReader(nodeScript)
	resultNode, err := cmd.Output()
	if err != nil {
		if failure, ok := err.(*exec.ExitError); ok {
			t.Fatalf("Node: %v: %s", err, failure.Stderr)
		}
		t.Fatal(err)
	}
	checkLiveOpcodeOriginalResults(t, resultNode)
	if strings.TrimSpace(string(resultNode)) != result.String() {
		t.Fatal("Node/goja observations differ")
	}
	if dir := os.Getenv("LIVE_OPCODE_EVIDENCE"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, "node.json"), resultNode, 0600); err != nil {
			t.Fatal(err)
		}
		version, err := exec.CommandContext(ctx, node, "--version").Output()
		if err != nil {
			t.Fatal(err)
		}
		if err := writeJSON(filepath.Join(dir, "manifest.json"), map[string]any{
			"extraction_sha256": digest(raw), "pjs_handlers_sha256": digest(pjsRaw),
			"script_sha256": digest([]byte(nodeScript)), "fixture_sha256": digest([]byte(liveOpcodeOriginalFixture)),
			"slots": []int{21, 41, 124, 132, 149, 163, 171, 176}, "comparisons_per_engine": 3696,
			"engines":                           []string{"goja (go.mod pin)", "Node " + strings.TrimSpace(string(version))},
			"raw_engine_observations_identical": true,
			"equivalence":                       "Original handlers versus original p.js sequences under separately supplied record layouts; alpha-renamed inferred closure names p/t retained and explicitly allowed only after descriptor-installation failure.",
			"limitations":                       "Controlled host records, reader/store boundaries and a closure-dispatch stub. Does not prove arbitrary-object equivalence, full application execution, fingerprint correctness or server acceptance.",
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func checkLiveOpcodeOriginalResults(t *testing.T, data []byte) {
	t.Helper()
	var rows []struct {
		Config    liveOpcodeOriginalCase `json:"config"`
		Live      json.RawMessage        `json:"live"`
		Reference json.RawMessage        `json:"reference"`
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3696 {
		t.Fatalf("incomplete comparison set: %d", len(rows))
	}
	for _, row := range rows {
		if string(row.Live) != string(row.Reference) {
			// Alpha-renaming is the mapper's stated equivalence relation, not
			// full observational equivalence. A failed defineProperty leaves the
			// original inferred name visible. Retain both raw observations, and
			// allow precisely this pair of source bindings, never arbitrary names.
			var original, reference map[string]any
			if err := json.Unmarshal(row.Live, &original); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(row.Reference, &reference); err != nil {
				t.Fatal(err)
			}
			oc, ook := original["closure"].(map[string]any)
			rc, rok := reference["closure"].(map[string]any)
			if row.Config.Kind == "closure" && ook && rok && oc["name"] == "p" && rc["name"] == "t" &&
				(row.Config.Mode == "define-first-throw" || row.Config.Mode == "define-second-throw") {
				oc["name"], rc["name"] = "<inferred-binding>", "<inferred-binding>"
			}
			if !reflect.DeepEqual(original, reference) {
				t.Fatalf("config %+v:\noriginal %s\nmapped   %s", row.Config, row.Live, row.Reference)
			}
		}
		if strings.Contains(string(row.Live), "fixture-underflow") {
			t.Fatalf("invalid fixture: %+v", row.Config)
		}
		if row.Config.Fault == 0 {
			checkLiveOpcodeOriginalBaseline(t, row.Config, row.Live)
		}
	}
	t.Logf("%d original-handler comparisons passed", len(rows))
}

// Assert that positive controls actually reach each promised operation. Equality
// between two handlers that both fail at the first fixture boundary is vacuous.
func checkLiveOpcodeOriginalBaseline(t *testing.T, config liveOpcodeOriginalCase, data json.RawMessage) {
	t.Helper()
	var result struct {
		Thrown string `json:"thrown"`
		Frame  struct {
			PC       string   `json:"pc"`
			Result   string   `json:"result"`
			Dispatch string   `json:"dispatch"`
			Args     []string `json:"register_arguments"`
		} `json:"frame"`
		Closure *struct {
			Name, Dispatch string
			Length         int
		} `json:"closure"`
		Invocations []json.RawMessage `json:"invocations"`
		Saved       []string          `json:"saved"`
		Pending     []string          `json:"pending"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	wantThrown := ""
	if config.Kind == "call" {
		if config.Mode == "missing" && strings.Contains(config.Prefix, "L") {
			wantThrown = "string:ball"
		} else if config.Mode == "call-throw" {
			wantThrown = "string:call-fault"
		} else if strings.HasPrefix(config.Mode, "vm") && config.Mode != "vm-foreign" {
			wantArgs := []string{"number:31", "number:37"}
			if config.Mode == "vm-empty" {
				wantArgs = []string{}
			}
			if result.Frame.PC != "number:100" || !reflect.DeepEqual(result.Frame.Args, wantArgs) ||
				result.Frame.Dispatch != map[bool]string{true: "undefined", false: "string:alpha"}[config.Mode == "vm-null-registry"] {
				t.Fatalf("VM call control did not switch frame: %+v: %s", config, data)
			}
		} else {
			want := "number:42"
			if config.Mode == "custom-apply" {
				want = "number:43"
			}
			if result.Frame.Result != want {
				t.Fatalf("native call control did not run: %+v: %s", config, data)
			}
		}
	} else if config.Kind == "closure" {
		if result.Closure == nil {
			t.Fatalf("closure control did not create a function: %+v", config)
		}
		if config.Mode == "invoke" || config.Mode == "invoke-twice" || config.Mode == "capture-mutated" || config.Mode == "null-scope" {
			want := 1
			if config.Mode == "invoke-twice" {
				want = 2
			}
			if len(result.Invocations) != want {
				t.Fatalf("closure invocation control did not dispatch: %+v: %s", config, data)
			}
		}
	} else if !reflect.DeepEqual(result.Saved, []string{"number:41", "number:42", "number:43"}) ||
		!reflect.DeepEqual(result.Pending, []string{"undefined", "undefined", "undefined"}) {
		t.Fatalf("try-state control did not save and clear fields: %+v: %s", config, data)
	}
	if result.Thrown != wantThrown {
		t.Fatalf("unexpected baseline exception: %+v: %s", config, data)
	}
}
