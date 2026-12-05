package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

var liveReflectSpecs = map[int][]string{167: {
	"get", "get-receiver", "get-throw", "get-key", "get-null", "get-invalid-key-order",
	"set", "set-receiver", "set-setter", "set-readonly", "set-primitive-receiver", "set-receiver-accessor", "set-receiver-host", "set-new-receiver-host",
	"has", "has-inherited", "delete", "delete-locked", "define", "define-locked", "descriptor", "descriptor-missing", "own-keys",
	"prototype", "prototype-set", "prototype-cycle", "prototype-locked", "extensible", "prevent",
	"object-prototype-primitive", "object-prototype-null", "object-set-primitive", "object-set-invalid-prototype",
	"object-create", "object-create-invalid", "object-descriptor-string", "object-descriptors", "object-names", "object-symbols",
	"object-keys", "object-values", "object-entries", "object-values-mutate", "object-values-throw", "object-define-many", "object-define-many-convert-throw", "object-define-many-write-throw",
	"object-prevent-primitive", "object-extensible-primitive", "object-freeze", "object-seal", "object-frozen", "object-sealed", "object-frozen-primitive", "object-freeze-accessor", "object-freeze-array",
	"object-has-own", "object-is-nan", "object-is-zero", "object-assign", "object-assign-getter", "object-assign-setter", "object-assign-throw", "object-assign-primitives",
	"get-reentrant", "set-reentrant-throw", "set-key-throws", "apply-basic", "apply-null-list", "apply-invalid-target", "apply-list-mutate", "object-assign-write-throw",
}}

// Execute the unchanged recovered apply handler around real native builtins.
// Inputs and observer code are generated research artifacts, never production.
const liveReflectHarness = `(function(){var pool={},results=[],s=globalThis;
function run(op,mode){var events=[],consumed=0,returned,error="",subject={x:7},receiver={tag:"receiver"},proto={p:11},sym=Symbol("s"),target,args,owner=Reflect;
function wire(v){if(v===subject)return "target";if(v===receiver)return "receiver";if(v===proto)return "prototype";if(v===Object.prototype)return "Object.prototype";if(v===String.prototype)return "String.prototype";if(v===undefined)return "undefined";if(v===null)return "null";if(typeof v==="number"){if(v!==v)return "number:NaN";if(Object.is(v,-0))return "number:-0"}if(typeof v!=="object"&&typeof v!=="function")return typeof v+":"+String(v);if(Array.isArray(v))return Array.prototype.map.call(v,wire);if(typeof v==="function")return "function";return props(v)}
function props(o){return Reflect.ownKeys(o).map(function(k){var d=Object.getOwnPropertyDescriptor(o,k),p={key:wire(k),enumerable:d.enumerable,configurable:d.configurable};if("value"in d){p.value=wire(d.value);p.writable=d.writable}else{p.get=wire(d.get);p.set=wire(d.set)}return p})}
function key(){return {[Symbol.toPrimitive]:function(h){events.push("key:"+h);return "x"}}}
function getter(){"use strict";events.push("get:"+(this===receiver?"receiver":this===subject?"target":"other"));if(mode==="get-throw")throw 53;return this.tag}
function access(o,k,g,set){Object.defineProperty(o,k,{get:g,set:set,enumerable:true,configurable:true})}
args=[subject,"x"];
switch(mode){
case "get":target=Reflect.get;break;case "get-receiver":case "get-throw":access(subject,"x",getter);target=Reflect.get;args.push(receiver);break;
case "get-key":target=Reflect.get;args[1]=key();break;case "get-null":target=Reflect.get;args[0]=null;break;case "get-invalid-key-order":target=Reflect.get;args=[7,key()];break;
case "get-reentrant":access(subject,"x",function(){events.push("outer:get");var v=Reflect.get(proto,"p",receiver);events.push("inner:return:"+v);return v});target=Reflect.get;args.push(receiver);break;
case "set-reentrant-throw":access(subject,"x",undefined,function(v){events.push("outer:set");Reflect.set(receiver,"got",v);throw 53});target=Reflect.set;args.push(19,receiver);break;
case "set-key-throws":target=Reflect.set;args=[subject,{[Symbol.toPrimitive]:function(h){events.push("key:"+h);throw 53}},19];break;
case "apply-basic":case "apply-null-list":case "apply-invalid-target":case "apply-list-mutate":target=Reflect.apply;var f=function(){"use strict";events.push("invoke:"+(this===receiver)+":"+Array.prototype.map.call(arguments,wire).join(","));return arguments.length};var list=[19,23];if(mode==="apply-null-list")list=null;if(mode==="apply-invalid-target")f=7,list={get length(){events.push("unexpected:length");return 1}};if(mode==="apply-list-mutate")list={get length(){events.push("list:length");return 3},get 0(){events.push("list:0");delete this[1];this[2]=11;return 7},1:9,2:0};args=[f,receiver,list];break;
case "set":target=Reflect.set;args.push(19);break;case "set-receiver":target=Reflect.set;args.push(19,receiver);break;
case "set-setter":access(subject,"x",undefined,function(v){"use strict";events.push("set:"+(this===receiver)+":"+v);this.got=v});target=Reflect.set;args.push(19,receiver);break;
case "set-readonly":Object.defineProperty(subject,"x",{writable:false});target=Reflect.set;args.push(19);break;
case "set-primitive-receiver":target=Reflect.set;args.push(19,7);break;
case "set-receiver-accessor":access(receiver,"x",getter,function(){events.push("unexpected:set")});target=Reflect.set;args.push(19,receiver);break;
case "set-receiver-host":case "set-new-receiver-host":if(mode==="set-receiver-host")receiver.x=3;var r=receiver,proxy=new Proxy(r,{getOwnPropertyDescriptor:function(t,k){events.push("own:"+String(k));return Reflect.getOwnPropertyDescriptor(t,k)},defineProperty:function(t,k,d){events.push("define:"+String(k)+":"+Object.keys(d).join(","));return Reflect.defineProperty(t,k,d)}});target=Reflect.set;args.push(19,proxy);break;
case "has":target=Reflect.has;break;case "has-inherited":Object.setPrototypeOf(subject,proto);target=Reflect.has;args[1]="p";break;
case "delete":target=Reflect.deleteProperty;break;case "delete-locked":Object.defineProperty(subject,"x",{configurable:false});target=Reflect.deleteProperty;break;
case "define":target=Reflect.defineProperty;args.push({value:19});break;case "define-locked":Object.defineProperty(subject,"x",{writable:false,configurable:false});target=Reflect.defineProperty;args.push({value:19});break;
case "descriptor":target=Reflect.getOwnPropertyDescriptor;break;case "descriptor-missing":target=Reflect.getOwnPropertyDescriptor;args[1]="absent";break;
case "own-keys":subject[2]=9;subject.a=11;subject[sym]=13;target=Reflect.ownKeys;args=[subject];break;
case "prototype":target=Reflect.getPrototypeOf;args=[subject];break;case "prototype-set":target=Reflect.setPrototypeOf;args=[subject,proto];break;
case "prototype-cycle":Object.setPrototypeOf(proto,subject);target=Reflect.setPrototypeOf;args=[subject,proto];break;
case "prototype-locked":Object.preventExtensions(subject);target=Reflect.setPrototypeOf;args=[subject,proto];break;
case "extensible":target=Reflect.isExtensible;args=[subject];break;case "prevent":target=Reflect.preventExtensions;args=[subject];break;
case "object-prototype-primitive":owner=Object;target=Object.getPrototypeOf;args=["hi"];break;case "object-prototype-null":owner=Object;target=Object.getPrototypeOf;args=[null];break;
case "object-set-primitive":owner=Object;target=Object.setPrototypeOf;args=[7,proto];break;case "object-set-invalid-prototype":owner=Object;target=Object.setPrototypeOf;args=[7,3];break;
case "object-create":owner=Object;target=Object.create;args=[proto,{a:{value:19,enumerable:true}}];break;case "object-create-invalid":owner=Object;target=Object.create;args=[7];break;
case "object-descriptor-string":owner=Object;target=Object.getOwnPropertyDescriptor;args=["hi","0"];break;
case "object-descriptors":access(subject,"a",getter);subject[sym]=13;owner=Object;target=Object.getOwnPropertyDescriptors;args=[subject];break;
case "object-names":case "object-symbols":case "object-keys":case "object-values":case "object-entries":subject[2]=9;subject.a=11;subject[sym]=13;Object.defineProperty(subject,"hidden",{value:17});owner=Object;target=Object[mode.slice(7)==="names"?"getOwnPropertyNames":mode.slice(7)==="symbols"?"getOwnPropertySymbols":mode.slice(7)];args=[subject];break;
case "object-values-mutate":case "object-values-throw":access(subject,"x",function(){events.push("get:x");delete subject.a;subject.b=23;if(mode==="object-values-throw")throw 53;return 19});subject.a=11;owner=Object;target=Object.values;args=[subject];break;
case "object-define-many":case "object-define-many-convert-throw":case "object-define-many-write-throw":var ds={a:{value:19,enumerable:true}};access(ds,"b",function(){events.push("descriptor:b");if(mode==="object-define-many-convert-throw")throw 53;return {value:23,enumerable:true}});if(mode==="object-define-many-write-throw")Object.defineProperty(subject,"b",{value:3});owner=Object;target=Object.defineProperties;args=[subject,ds];break;
case "object-prevent-primitive":owner=Object;target=Object.preventExtensions;args=[7];break;case "object-extensible-primitive":owner=Object;target=Object.isExtensible;args=[7];break;
case "object-freeze":case "object-seal":case "object-frozen":case "object-sealed":case "object-frozen-primitive":case "object-freeze-accessor":case "object-freeze-array":owner=Object;args=[subject];if(mode==="object-freeze-accessor")access(subject,"a",getter);if(mode==="object-freeze-array")subject=[7,9],args=[subject];if(mode==="object-frozen-primitive")args=[7];if(mode==="object-frozen"||mode==="object-sealed")Object.freeze(subject);target=mode==="object-seal"?Object.seal:mode==="object-sealed"?Object.isSealed:mode.indexOf("object-frozen")===0?Object.isFrozen:Object.freeze;break;
case "object-has-own":owner=Object;target=Object.hasOwn;args=[subject,key()];break;case "object-is-nan":owner=Object;target=Object.is;args=[NaN,NaN];break;case "object-is-zero":owner=Object;target=Object.is;args=[0,-0];break;
case "object-assign":case "object-assign-getter":case "object-assign-setter":case "object-assign-throw":case "object-assign-primitives":case "object-assign-write-throw":owner=Object;target=Object.assign;var source={a:19};source[sym]=23;if(mode==="object-assign-getter"||mode==="object-assign-throw")access(source,"a",function(){events.push("source:a");source.b=31;if(mode==="object-assign-throw")throw 53;return 19});if(mode==="object-assign-setter")access(subject,"a",undefined,function(v){events.push("target:a:"+v);this.got=v});if(mode==="object-assign-write-throw")Object.defineProperty(subject,"x",{writable:false}),source.x=23;args=mode==="object-assign-primitives"?[subject,null,"hi",7]:[subject,source];break;
}
var input=[owner,target,args],state={R:[1,{},"old"]};try{pool[op](state,function(){events.push("read:value");return input[consumed++]},function(){throw "unexpected destination"},null,null,[null,null,null,null,"metadata"]);returned=state.R[2]}catch(e){error=e&&e.name?"error:"+e.name:wire(e)}
results.push({opcode:op,mode:mode,events:events,consumed:consumed,error:error,result:wire(returned),subject:props(subject),receiver:props(receiver),prototype:wire(Object.getPrototypeOf(subject)),extensible:Object.isExtensible(subject)});
}
`

func liveReflectProbes(input, reference, out string) error {
	if err := liveHandlerProbes(input, reference, out, liveReflectHarness, liveReflectSpecs); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(out, "original-calls.js"))
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "frida.js"), append([]byte("function __callReport(report){send(report)}\n"), b...), 0600)
}
func emitLiveReflectFixture(input, reference, out string) error {
	return emitLiveProfiledHandlerFixture(input, reference, out, "livereflect-original.json", liveReflectSpecs, func(source string) bool { _, ok := vm.CompileLiveHandler(source); return ok }, "Native Object/Reflect through the exact original apply handler. Synthetic object/prototype/receiver aliases, complete own descriptor snapshots, key/coercion/callback order and partial effects. Explicit receiver Proxy is a declared test host, not general Proxy implementation. No generic VM state/frame/scope mirrors, browser completion or independently produced headers.")
}

func importLiveReflectFrida(input, out string) error {
	return importLiveHandlerFridaReport(input, out, len(liveReflectSpecs[167]))
}

func importLiveHandlerFridaReport(input, out string, expected int) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var report struct {
		Events          []json.RawMessage
		EventsTruncated bool `json:"events_truncated"`
	}
	if err = json.Unmarshal(b, &report); err != nil {
		return err
	}
	if report.EventsTruncated || len(report.Events) != 1 {
		return fmt.Errorf("incomplete Frida reflection report")
	}
	var result struct{ Results []json.RawMessage }
	if err = json.Unmarshal(report.Events[0], &result); err != nil {
		return err
	}
	if len(result.Results) != expected {
		return fmt.Errorf("Frida reflection case count mismatch")
	}
	return os.WriteFile(filepath.Join(out, "frida.json"), append(report.Events[0], '\n'), 0600)
}
