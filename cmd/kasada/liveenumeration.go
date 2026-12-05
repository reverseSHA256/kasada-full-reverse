package main

import "github.com/reverseSHA256/kasada-full-reverse/vm"

const liveEnumerationHarness = `(function(){var pool={},results=[],s=globalThis;
function run(op,mode){
var events=[],nativePush=Array.prototype.push,savedPush=Object.getOwnPropertyDescriptor(Array.prototype,"push"),savedArray=globalThis.Array;
function log(x){nativePush.call(events,x)}
var parent={inherited:1},input=Object.create(parent);input.b=2;input[2]=3;input.a=4;
switch(mode){
case "null":input=null;break;
case "undefined":input=undefined;break;
case "number":input=7;break;
case "empty":input={};break;
case "string":input="A\ud83d\ude42B";break;
case "nonenum-shadow":parent={hidden:1,shown:2};input=Object.create(parent);Object.defineProperty(input,"hidden",{value:3});input.own=4;break;
case "symbols":input={visible:1};input[Symbol("hidden")]=2;break;
case "integer-order":input={};input.b=1;input[10]=1;input[2]=1;input.a=1;input["01"]=1;break;
case "replace-array":globalThis.Array=function(){log("replacement-array");throw 53};break;
}
if(mode==="push-getter"||mode==="push-throw"||mode==="push-mutates-input")Object.defineProperty(savedArray.prototype,"push",{configurable:true,get:function(){log("get:push");if(mode==="push-throw")throw 53;return function(key){log("push:"+key);if(mode==="push-mutates-input")delete parent.inherited;return nativePush.call(this,mode==="push-getter"?"changed:"+key:key)}}});
var output=null,error="",returned;
function read(){log("read:value");if(mode==="reader-throw")throw 53;return input}
function store(n,value){log("store");output=value;if(mode==="store-throw")throw 53}
try{returned=pool[op]({},read,store,function(){},[],[])}catch(e){error=typeof e+":"+String(e)}finally{Object.defineProperty(savedArray.prototype,"push",savedPush);globalThis.Array=savedArray}
results.push({opcode:op,mode:mode,events:events,keys:output,error:error,returned:typeof returned+":"+String(returned)});
}
`

var liveEnumerationSpecs = map[int][]string{52: {"normal", "null", "undefined", "number", "empty", "string", "nonenum-shadow", "symbols", "integer-order", "replace-array", "push-getter", "push-throw", "push-mutates-input", "reader-throw", "store-throw"}}

func liveEnumerationProbes(input, reference, out string) error {
	return liveHandlerProbes(input, reference, out, liveEnumerationHarness, liveEnumerationSpecs)
}

func emitLiveEnumerationFixture(input, reference, out string) error {
	return emitLiveObservedHandlerFixture(input, reference, out, "liveenumeration-original.json", liveEnumerationSpecs, func(source string) bool { _, ok := vm.CompileLiveEnumeration(source); return ok }, "Original enumeration handler with ordinary inputs and controlled mutable Array.prototype.push. Proxy trap scheduling remains a runtime-specific host responsibility; no complete object/browser host or application run.")
}
