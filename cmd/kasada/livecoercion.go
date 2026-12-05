package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

const liveCoercionHarness = `(function(){var pool={},results=[],s=globalThis,shapes=SHAPES;
function run(op,mode){
var events=[],position=0,mutation=0,output=null,error="",returned;
function wire(v){if(v===null)return {kind:"null"};var k=typeof v;if(k==="number"){var b=new ArrayBuffer(8),d=new DataView(b);d.setFloat64(0,v,false);var h="";for(var i=0;i<8;i++)h+=d.getUint8(i).toString(16).padStart(2,"0");return {kind:k,bits:h}}if(k==="string"){var a=[];for(var i=0;i<v.length;i++)a.push(v.charCodeAt(i));return {kind:k,units:a}}if(k==="boolean")return {kind:k,boolean:v};if(k==="symbol")return {kind:k,description:v.description};return {kind:k}}
function object(index){
var value={};
Object.defineProperty(value,Symbol.toPrimitive,{get:function(){events.push("get:"+index+":@@toPrimitive");
if(mode==="fallback-number")return null;if(mode==="noncallable-exotic")return 1;
return function(hint){events.push("coerce:"+index+":"+hint);if((mode==="left-throw"&&index===0)||(mode==="right-throw"&&index===1))throw 53;if(mode==="returns-object")return value;if(mode==="mutates-next-read")mutation=20;if(mode==="exotic-string"&&index===0)return "x";return index===0?7:3}
}});
Object.defineProperty(value,"valueOf",{get:function(){events.push("get:"+index+":valueOf");return function(){events.push("valueOf:"+index);return value}}});
Object.defineProperty(value,"toString",{get:function(){events.push("get:"+index+":toString");return function(){events.push("toString:"+index);return index===0?"7":"3"}}});
return value}
var left=object(0),right=object(1),symbol=Symbol("test");
function read(kind){events.push("read:"+kind+":"+position+":"+mutation);var i=position++;
if(mode==="reader-throw"&&i===1)throw 53;
if(mode==="same-object")return left;
if(mode==="symbol")return symbol;
if(mode==="object-null")return i===0?left:null;
if(mode==="object-boolean")return i===0?left:true;
return i===0?left:i===1?right:11+i+mutation}
function tagged(){return read("value")};function raw(){return read("register")};function store(n,v){events.push("store");output=wire(v)}
try{returned=pool[op]({},tagged,store,null,null,[null,null,null,null,null,raw])}catch(e){error=e&&e.name?"error:"+e.name:typeof e+":"+String(e)}
results.push({opcode:op,mode:mode,events:events,output:output,error:error,returned:wire(returned)});
}
`

func equivalentCoercionNaN(runtime string, baseline, observed map[string]any) bool {
	if runtime != "goja.json" || !equalCallFields(baseline, observed, "output") {
		return false
	}
	a, okA := baseline["output"].(map[string]any)
	b, okB := observed["output"].(map[string]any)
	if !okA || !okB || !equalCallFields(a, b, "bits") || a["kind"] != "number" {
		return false
	}
	for _, output := range []map[string]any{a, b} {
		bits, ok := output["bits"].(string)
		if !ok || len(bits) != 16 {
			return false
		}
		number, err := strconv.ParseUint(bits, 16, 64)
		if err != nil || !math.IsNaN(math.Float64frombits(number)) {
			return false
		}
	}
	return true
}

func emitLiveCoercionFixture(input, reference, out string) error {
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
	specs := map[int][]string{}
	for _, handler := range original.Handlers {
		if _, ok := vm.CompileLivePrimitive(handler.Source); ok {
			specs[handler.Opcode] = liveCoercionModes
		}
	}
	differences := []map[string]any{}
	equivalent := func(runtime string, baseline, observed map[string]any) bool {
		if !equivalentCoercionNaN(runtime, baseline, observed) {
			return false
		}
		differences = append(differences, map[string]any{"runtime": runtime, "opcode": baseline["opcode"], "mode": baseline["mode"], "baseline_output": baseline["output"], "observed_output": observed["output"], "reason": "Both outputs are IEEE 754 NaN; SameValue agrees. Raw payload bits differ and remain retained."})
		return true
	}
	path := "vm/testdata/livecoercion-original.json"
	if err = emitLiveObservedHandlerFixture(input, reference, out, filepath.Base(path), specs, func(source string) bool { _, ok := vm.CompileLivePrimitive(source); return ok }, "Original source-bound arithmetic handlers with controlled coercible objects and Symbols. BigInt, complete object/prototype/realm hosts, mutable dispatch and independent application execution remain outside this comparison.", equivalent); err != nil {
		return err
	}
	fixtureBytes, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var fixture map[string]any
	if err = json.Unmarshal(fixtureBytes, &fixture); err != nil {
		return err
	}
	fixture["runtime_representation_differences"] = differences
	fixture["comparison"] = "All fields agree exactly except classified NaN payload bits; expected cases retain the original Node bits."
	if err = writeJSON(path, fixture); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "runtime-comparison.json"), map[string]any{"cases": len(specs) * len(liveCoercionModes), "handler_slots": len(specs), "runtime_sha256": fixture["runtime_sha256"], "representation_differences": differences, "semantic_disagreements": []any{}})
}

var liveCoercionModes = []string{"exotic-number", "exotic-string", "fallback-number", "left-throw", "right-throw", "noncallable-exotic", "returns-object", "mutates-next-read", "reader-throw", "same-object", "symbol", "object-null", "object-boolean"}

func liveCoercionProbes(input, reference, out string) error {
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
	shapes := map[int]vm.LivePrimitivePlan{}
	specs := map[int][]string{}
	for _, handler := range original.Handlers {
		if plan, ok := vm.CompileLivePrimitive(handler.Source); ok {
			shapes[handler.Opcode] = plan
			specs[handler.Opcode] = liveCoercionModes
		}
	}
	data, err := json.Marshal(shapes)
	if err != nil {
		return err
	}
	harness := strings.Replace(liveCoercionHarness, "SHAPES", string(data), 1)
	return liveHandlerProbes(input, reference, out, harness, specs)
}
