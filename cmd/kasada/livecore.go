package main

import "github.com/reverseSHA256/kasada-full-reverse/vm"

const liveCoreHarness = `(function(){var pool={},results=[],s=globalThis;
function run(op,mode){var events=[],outputs=[],consumed=0,receiver={label:"receiver"},captured=[],seenReceiver,returned,list,target;
function wire(v){if(v===undefined)return "undefined";if(v===null)return "null";if(typeof v==="symbol")return "symbol";if(typeof v==="number"){if(v!==v)return "number:NaN";if(Object.is(v,-0))return "number:-0"}return typeof v+":"+String(v)}
target=function(){"use strict";events.push("invoke");seenReceiver=this;captured=Array.prototype.slice.call(arguments);return 73};list=[7,9];
if(op===167){switch(mode){
case "null":list=null;break;case "undefined":list=undefined;break;case "sparse":list=new Array(3);list[1]=9;break;
case "arraylike":list={0:7,1:9,length:2};break;case "fractional":list={0:7,1:9,2:11,length:2.9};break;case "negative":list={length:-3};break;case "nan":list={length:NaN};break;
case "length-object":list={0:7,1:9,2:11,length:{valueOf:function(){events.push("length:valueOf");return "3"}}};break;
case "length-fallback":list={0:7,length:{valueOf:function(){events.push("length:valueOf");return {}},toString:function(){events.push("length:toString");return "1"}}};break;
case "length-symbol":list={length:Symbol("length")};break;case "primitive":list=7;break;
case "length-throws":list={get length(){events.push("length:get");throw 53}};break;
case "element-throws":list={length:3,get 0(){events.push("element:0");return 7},get 1(){events.push("element:1");throw 53}};break;
case "mutation":list={get length(){events.push("length:get");return 3},get 0(){events.push("element:0");delete this[1];this[2]=11;return 7},1:9,2:0};break;
case "receiver-null":receiver=null;break;case "receiver-number":receiver=7;break;case "callee-throws":target=function(){"use strict";events.push("invoke");throw 53};break;
}
if(mode.indexOf("slice-")===0||mode.indexOf("concat-")===0||mode.indexOf("splice-")===0){receiver=[7,9,11];target=mode.indexOf("splice-")===0?Array.prototype.splice:mode.indexOf("concat-")===0?Array.prototype.concat:Array.prototype.slice;list=[];
switch(mode){case "slice-basic":list=[1,3];break;case "slice-negative":list=[-2,-1];break;case "slice-fractional":list=[0.9,2.9];break;case "slice-empty":list=[3,1];break;case "slice-hole":delete receiver[1];break;
case "slice-generic":receiver={0:7,2:11,length:3};break;
case "slice-inherited":receiver=Object.assign(Object.create({1:9}),{0:7,2:11,length:3});break;
case "slice-getter":Object.defineProperty(receiver,0,{get:function(){events.push("element:0");return 7}});break;
case "slice-delete":Object.defineProperty(receiver,0,{get:function(){events.push("element:0");delete this[1];return 7}});break;
case "slice-length-object":receiver={0:7,length:{valueOf:function(){events.push("length:valueOf");return 1}}};break;
case "slice-start-object":list=[{valueOf:function(){events.push("start:valueOf");return 1}}];break;
case "slice-species":receiver.constructor={[Symbol.species]:function(length){events.push("species:"+length);return {}}};break;
case "slice-constructor-primitive":receiver.constructor=7;break;
case "slice-constructor-throws":Object.defineProperty(receiver,"constructor",{get:function(){events.push("constructor:get");throw 53}});break;
case "concat-basic":list=[[13,15],17];break;
case "concat-holes":delete receiver[1];var extra=new Array(2);extra[1]=15;list=[extra];break;
case "concat-spreadable":list=[{0:13,length:2,[Symbol.isConcatSpreadable]:true}];break;
case "concat-length-object":list=[{0:13,length:{valueOf:function(){events.push("length:valueOf");return 1}},[Symbol.isConcatSpreadable]:true}];break;
case "concat-spread-throws":list=[{get [Symbol.isConcatSpreadable](){events.push("spread:get");throw 53}}];break;
case "concat-delete":var extra=[13,15];Object.defineProperty(extra,0,{get:function(){events.push("element:0");delete this[1];return 13}});list=[extra];break;
case "concat-species":receiver.constructor={[Symbol.species]:function(length){events.push("species:"+length);return {}}};list=[[13]];break;
case "concat-overflow":list=[{length:9007199254740991,[Symbol.isConcatSpreadable]:true}];break;
case "splice-replace":list=[1,1,13,15];break;
case "splice-remove":list=[0,2];break;
case "splice-negative":list=[-2,1];break;
case "splice-no-args":break;
case "splice-one-arg":list=[1];break;
case "splice-insert":list=[1,0,13];break;
case "splice-holes":delete receiver[1];list=[0,2];break;
case "splice-generic":receiver={0:7,2:11,length:3};list=[1,1,13];break;
case "splice-delete":Object.defineProperty(receiver,0,{get:function(){events.push("element:0");delete this[1];return 7},configurable:true});list=[0,2];break;
case "splice-readonly-length":Object.defineProperty(receiver,"length",{writable:false});list=[1,1];break;
case "splice-nonconfig":Object.defineProperty(receiver,"2",{configurable:false});list=[1,2];break;
case "splice-count-object":list=[1,{valueOf:function(){events.push("count:valueOf");return 1}}];break;
}}
var input=[receiver,target,list],state={R:[1,{},"old"]},error="";try{pool[op](state,function(){events.push("read:value");return input[consumed++]},function(){throw "unexpected destination"},null,null,[null,null,null,null,"metadata"]);returned=state.R[2]}catch(e){error=e&&e.name?"error:"+e.name:wire(e)}
if(mode.indexOf("slice-")===0||mode.indexOf("concat-")===0||mode.indexOf("splice-")===0){var description=null;if(returned!==undefined){var keys=Object.keys(returned);description={array:Array.isArray(returned),length:returned.length,keys:keys,values:keys.map(function(k){return wire(returned[k])})}}var result={opcode:op,mode:mode,events:events,consumed:consumed,result:description,error:error};if(mode.indexOf("splice-")===0){var keys=Object.keys(receiver);result.subject={length:receiver.length,keys:keys,values:keys.map(function(k){var d=Object.getOwnPropertyDescriptor(receiver,k);return "value"in d?wire(d.value):"accessor"})}}results.push(result)}else results.push({opcode:op,mode:mode,events:events,consumed:consumed,result:wire(returned),error:error,args:captured.map(wire),receiver:seenReceiver===receiver&&events.indexOf("invoke")>=0});
}else{var value=mode==="string"?"3":mode==="boolean"?true:mode==="null"?null:mode==="undefined"?undefined:mode==="symbol"?Symbol("element"):mode==="nan"?NaN:mode==="infinity"?Infinity:mode==="fractional"?2.5:mode==="negative"?-1:mode==="zero"?0:3,error="",array;
try{pool[op]({},function(){events.push("read:value");consumed++;return value},function(n,v){events.push("store");array=v},null,null,[])}catch(e){error=e&&e.name?"error:"+e.name:wire(e)}
results.push({opcode:op,mode:mode,events:events,consumed:consumed,error:error,length:array?array.length:null,keys:array?Object.keys(array):[],values:array?Object.keys(array).map(function(k){return wire(array[k])}):[]})}
}
`

var liveCoreSpecs = map[int][]string{167: {"dense", "null", "undefined", "sparse", "arraylike", "fractional", "negative", "nan", "length-object", "length-fallback", "length-symbol", "primitive", "length-throws", "element-throws", "mutation", "receiver-null", "receiver-number", "callee-throws", "slice-basic", "slice-negative", "slice-fractional", "slice-empty", "slice-hole", "slice-generic", "slice-inherited", "slice-getter", "slice-delete", "slice-length-object", "slice-start-object", "slice-species", "slice-constructor-primitive", "slice-constructor-throws", "concat-basic", "concat-holes", "concat-spreadable", "concat-length-object", "concat-spread-throws", "concat-delete", "concat-species", "concat-overflow"}, 185: {"three", "zero", "string", "boolean", "null", "undefined", "symbol", "nan", "infinity", "fractional", "negative"}}

func init() {
	liveCoreSpecs[167] = append(liveCoreSpecs[167], "splice-replace", "splice-remove", "splice-negative", "splice-no-args", "splice-one-arg", "splice-insert", "splice-holes", "splice-generic", "splice-delete", "splice-readonly-length", "splice-nonconfig", "splice-count-object")
}

func liveCoreProbes(input, reference, out string) error {
	return liveHandlerProbes(input, reference, out, liveCoreHarness, liveCoreSpecs)
}
func emitLiveCoreFixture(input, reference, out string) error {
	return emitLiveProfiledHandlerFixture(input, reference, out, "livecore-original.json", liveCoreSpecs, func(source string) bool { _, ok := vm.CompileLiveHandler(source); return ok }, "Original apply/Array handler with ordinary native Function.prototype.apply and Array construction. Node baseline; all other runtime profiles and differences are retained without asserting engine equality. Controlled realm probes, not SDK/browser completion.")
}
