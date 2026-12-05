package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

const liveArraysHarness = `(function(){var pool={},results=[],s=globalThis;
function run(op,mode){
var events=[],outputs=[],setup=[],subject=[7,9],key="2",value=23,conversions=0;
function wire(v){if(v===undefined)return "undefined";if(v===null)return "null";return typeof v+":"+String(v)}
switch(mode){
case "sparse":key="5";break;
case "index-max":key="4294967294";break;
case "index-not-array":key="4294967295";break;
case "index-leading-zero":key="01";break;
case "delete-index":key="0";break;
case "delete-length":key="length";break;
case "delete-locked":key="1";Object.defineProperty(subject,key,{configurable:false});break;
case "length-grow":key="length";value=5;break;
case "length-shrink":key="length";value=1;break;
case "length-locked-index":subject.push(11);Object.defineProperty(subject,"1",{configurable:false});key="length";value=0;break;
case "shrink-and-freeze":subject.push(11);Object.defineProperty(subject,"1",{configurable:false});setup.push(Reflect.defineProperty(subject,"length",{value:0,writable:false}));key="length";break;
case "length-readonly":Object.defineProperty(subject,"length",{writable:false});break;
case "index-in-readonly-length":Object.defineProperty(subject,"length",{writable:false});key="0";break;
case "length-fraction":key="length";value=1.5;break;
case "length-negative":key="length";value=-1;break;
case "length-nan":key="length";value=NaN;break;
case "length-large":key="length";value=4294967296;break;
case "length-negative-zero":key="length";value=-0;break;
case "length-object":case "length-object-flips":case "length-object-throw":case "length-readonly-object":case "length-coercion-freezes":case "length-coercion-grows":
key="length";if(mode==="length-readonly-object")Object.defineProperty(subject,"length",{writable:false});
value={[Symbol.toPrimitive]:function(hint){events.push("length:"+hint+":"+(++conversions));if(mode==="length-object-throw")throw 53;if(mode==="length-coercion-freezes")Object.defineProperty(subject,"length",{writable:false});if(mode==="length-coercion-grows")subject[4]=33;return mode==="length-object-flips"?conversions:1}};break;
case "inherited-index-setter":var prototype=Object.create(Array.prototype);Object.defineProperty(prototype,"2",{set:function(v){events.push("setter:"+(this===subject)+":"+wire(v))},configurable:true});Object.setPrototypeOf(subject,prototype);break;
case "define-length-attributes":setup.push(Reflect.defineProperty(subject,"length",{configurable:true}));key="length";break;
case "array-prototype-cycle":var parent={};Object.setPrototypeOf(subject,parent);setup.push(Reflect.setPrototypeOf(parent,subject));key="length";break;
}
var args=op===121?[subject,key,value]:[subject,key],position=0,error="",returned;
function read(){events.push("read:value");return args[position++]}
function store(n,v){events.push("store:"+wire(v));outputs.push(wire(v))}
try{returned=pool[op]({},read,store,null,null,[])}catch(e){error=e&&e.name?"error:"+e.name:wire(e)}
var own=Reflect.ownKeys(subject).map(function(k){var d=Object.getOwnPropertyDescriptor(subject,k),p={key:wire(k),enumerable:d.enumerable,configurable:d.configurable};if("value"in d){p.value=wire(d.value);p.writable=d.writable}else{p.getter=!!d.get;p.setter=!!d.set}return p});
results.push({opcode:op,mode:mode,events:events,outputs:outputs,error:error,returned:wire(returned),consumed:position,setup:setup,own:own});
}
`

var liveArraySpecs = map[int][]string{
	121: {"append", "sparse", "index-max", "index-not-array", "index-leading-zero", "length-grow", "length-shrink", "length-locked-index", "length-readonly", "index-in-readonly-length", "length-fraction", "length-negative", "length-nan", "length-large", "length-negative-zero", "length-object", "length-object-flips", "length-object-throw", "length-readonly-object", "length-coercion-freezes", "length-coercion-grows", "inherited-index-setter"},
	134: {"shrink-and-freeze", "define-length-attributes", "array-prototype-cycle"},
	151: {"delete-index", "delete-length", "delete-locked"},
}

func liveArrayProbes(input, reference, out string) error {
	return liveHandlerProbes(input, reference, out, liveArraysHarness, liveArraySpecs)
}
func emitLiveArrayFixture(input, reference, out string) error {
	differences := []map[string]any{}
	equivalent := func(runtime string, baseline, observed map[string]any) bool {
		if !equivalentArrayLengthObservation(runtime, baseline, observed) {
			return false
		}
		differences = append(differences, map[string]any{"runtime": runtime, "opcode": baseline["opcode"], "mode": baseline["mode"], "baseline_events": baseline["events"], "observed_events": observed["events"], "reason": "Node omits object conversion for assignment to readonly length; goja and QJS convert twice. Every other recorded field agrees; no universal runtime claim."})
		return true
	}
	filename := "livearrays-original.json"
	if err := emitLiveObservedHandlerFixture(input, reference, out, filename, liveArraySpecs, func(source string) bool { _, ok := vm.CompileLiveHandler(source); return ok }, "Original set/get/delete handlers on arrays, including native length definition/conversion and prototype setup. Node baseline; the readonly-length conversion disagreement with goja/QJS is recorded explicitly. Does not establish typed arrays, Proxies, every Array method, browser or application execution.", equivalent); err != nil {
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
	fixture["expected_results_runtime"] = "Node; goja/QJS differ on readonly length object conversion as explicitly recorded"
	if err = writeJSON(path, fixture); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "runtime-comparison.json"), map[string]any{"cases": 28, "runtime_sha256": fixture["runtime_sha256"], "runtime_exceptions": differences})
}

func equivalentArrayLengthObservation(runtime string, baseline, observed map[string]any) bool {
	if (runtime != "goja.json" && runtime != "frida.json") || baseline["opcode"] != float64(121) || baseline["mode"] != "length-readonly-object" || !equalCallFields(baseline, observed, "events") {
		return false
	}
	nodeEvents := []any{"read:value", "read:value", "read:value"}
	otherEvents := []any{"read:value", "read:value", "read:value", "length:number:1", "length:number:2"}
	return reflect.DeepEqual(baseline["events"], nodeEvents) && reflect.DeepEqual(observed["events"], otherEvents)
}
