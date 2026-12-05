package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// The unchanged closure handler builds the function. Calls/construction use
// native engine operations; the nested bytecode runner remains a labelled stub.
const liveFunctionsHarness = `(function(){var pool={},results=[],s=globalThis;
function run(op,mode){
var events=[],frames=[],states=[],created,subject={},returnedObject={},alternate={},root={v:[],I:undefined},state={R:[17,root,"old"]},position=0,args=[100,"named",2];
function receiverName(value){if(value===s)return "global";if(value===subject)return "subject";if(value!==null&&typeof value==="object"){if(Object.getPrototypeOf(value)===created.prototype)return "instance";if(Object.getPrototypeOf(value)===Object.prototype)return "object-prototype"}return typeof value}
function wire(value){if(value===undefined)return "undefined";if(value===null)return "null";if(value===created)return "function-self";if(value===returnedObject)return "returned-object";if(typeof value==="object")return receiverName(value);return typeof value+":"+String(value)}
function read(){events.push("read:value");return args[position++]}
function store(n,value){events.push("store:function");created=value}
var depth=0;
function nested(inner){
events.push("vm-run");var scope=inner.R[1];frames.push({pc:wire(inner.R[0]),receiver:receiverName(scope._),parent:scope.O===root,callee:scope.T===created,argument_count:inner.R[3].length,arguments:Array.prototype.slice.call(inner.R,4).map(wire),fresh:states.indexOf(inner)<0});states.push(inner);
if(mode==="throw")throw 53;
if(mode==="reenter"&&depth===0){depth++;var value=created.call(subject,11);events.push("nested:"+wire(value));depth--}
inner.R[2]=mode==="construct-object"||mode==="return-object"?returnedObject:42;
}
var error="",result;
try{
pool[op](state,read,store,function(){events.push("scope");return root},[],[j,D,h,nested,"metadata"]);
if(mode==="replace-prototype-object")created.prototype=alternate;
if(mode==="replace-prototype-primitive")created.prototype=5;
if(mode.indexOf("construct")===0||mode.indexOf("replace-prototype")===0)result=new created(7,9);
else if(mode==="call-null")result=created.call(null,7,9);
else if(mode==="call-undefined")result=created.call(undefined,7,9);
else if(mode==="call-subject")result=created.call(subject,7,9);
else {result=created(7,9);if(mode==="repeat"){events.push("first:"+wire(result));result=created.call(subject,11)}}
}catch(e){error=e&&e.name?"error:"+e.name:wire(e)}
function own(object,prototypeObject){return Reflect.ownKeys(object).map(function(key){var d=Object.getOwnPropertyDescriptor(object,key),r={key:String(key),enumerable:d.enumerable,configurable:d.configurable};if("value"in d){r.value=key==="prototype"?typeof d.value==="object"?"prototype-object":wire(d.value):key==="metadata"?"metadata-object":wire(d.value);r.writable=d.writable}else{r.getter=!!d.get;r.setter=!!d.set}return r})}
results.push({opcode:op,mode:mode,events:events,frames:frames,error:error,result:wire(result),own:own(created),prototype:created.prototype&&typeof created.prototype==="object"?own(created.prototype):null,metadata_self:created.metadata.u===created});
}
`

var liveFunctionSpecs = map[int][]string{82: {"direct", "call-null", "call-undefined", "call-subject", "construct-primitive", "construct-object", "return-object", "throw", "replace-prototype-object", "replace-prototype-primitive", "repeat", "reenter"}}

func liveFunctionProbes(input, reference, out string) error {
	return liveHandlerProbes(input, reference, out, liveFunctionsHarness, liveFunctionSpecs)
}

func emitLiveFunctionFixture(input, reference, out string) error {
	differences := []map[string]any{}
	equivalent := func(runtime string, baseline, observed map[string]any) bool {
		if !equivalentFunctionOwnProperties(runtime, baseline, observed) {
			return false
		}
		differences = append(differences, map[string]any{"runtime": runtime, "opcode": baseline["opcode"], "mode": baseline["mode"], "baseline_own": baseline["own"], "observed_own": observed["own"], "reason": "Node exposes legacy arguments/caller own properties; QJS omits them; goja also changes prototype property creation order. Only these exact descriptor arrays differ."})
		return true
	}
	filename := "livefunctions-original.json"
	if err := emitLiveObservedHandlerFixture(input, reference, out, filename, liveFunctionSpecs, func(source string) bool { _, ok := vm.CompileLiveClosure(source); return ok }, "Unchanged closure handler plus native function call/construction and own descriptors. Node baseline; exact goja/QJS own-property differences are retained. Nested VM runner is a stub. No actual bytecode loop, complete realm, legacy active caller introspection or application run.", equivalent); err != nil {
		return err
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
	fixture["runtime_exceptions"] = differences
	fixture["expected_results_runtime"] = "Node; exact function own-property variants for goja/QJS retained separately"
	if err = writeJSON(path, fixture); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "runtime-comparison.json"), map[string]any{"cases": 12, "runtime_sha256": fixture["runtime_sha256"], "runtime_exceptions": differences, "unchanged_fields": "Calls, construction, receiver/frame identities, return/throw values and prototype contents agree exactly."})
}

func equivalentFunctionOwnProperties(runtime string, baseline, observed map[string]any) bool {
	if runtime != "goja.json" && runtime != "frida.json" || baseline["opcode"] != float64(82) || !equalCallFields(baseline, observed, "own") {
		return false
	}
	mode, ok := baseline["mode"].(string)
	if !ok {
		return false
	}
	known := false
	for _, candidate := range liveFunctionSpecs[82] {
		if candidate == mode {
			known = true
		}
	}
	if !known {
		return false
	}
	data := func(key, value string, writable, enumerable, configurable bool) any {
		return map[string]any{"key": key, "value": value, "writable": writable, "enumerable": enumerable, "configurable": configurable}
	}
	prototypeValue := "prototype-object"
	if mode == "replace-prototype-primitive" {
		prototypeValue = "number:5"
	}
	fields := map[string]any{
		"length": data("length", "number:2", false, false, true), "name": data("name", "string:named", false, false, true),
		"arguments": data("arguments", "null", false, false, false), "caller": data("caller", "null", false, false, false),
		"prototype": data("prototype", prototypeValue, true, false, false), "metadata": data("metadata", "metadata-object", true, true, true),
	}
	array := func(keys ...string) []any {
		out := []any{}
		for _, key := range keys {
			out = append(out, fields[key])
		}
		return out
	}
	wantNode := array("length", "name", "arguments", "caller", "prototype", "metadata")
	wantRuntime := array("length", "name", "prototype", "metadata")
	if runtime == "goja.json" {
		wantRuntime = array("prototype", "length", "name", "metadata")
		if strings.HasPrefix(mode, "construct") || strings.HasPrefix(mode, "replace-prototype") {
			wantRuntime = array("length", "name", "metadata", "prototype")
		}
	}
	return reflect.DeepEqual(baseline["own"], wantNode) && reflect.DeepEqual(observed["own"], wantRuntime)
}
