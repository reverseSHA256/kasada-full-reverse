package main

import "github.com/reverseSHA256/kasada-full-reverse/vm"

var liveJoinSpecs = map[int][]string{167: {"join-basic", "join-default", "join-holes-inherited", "join-primitive", "join-null", "join-null-order", "join-separator-symbol-empty", "join-element-symbol", "join-length-order", "join-separator-mutation", "join-getter-mutation", "join-cycle", "toString-basic", "toString-custom-join", "toString-invalid-join", "toString-null", "join-throw-element"}}

const liveJoinHarness = `(function(){var pool={},results=[],s=globalThis;
function run(op,mode){var events=[],consumed=0,state={R:[1,{},"old"]},error="",returned,receiver=["a",null,undefined,3],target=Array.prototype.join,args=["|"];
function wire(v){if(v===null)return {kind:"null"};var kind=typeof v;if(kind==="string"){var units=[];for(var i=0;i<v.length;i++)units.push(v.charCodeAt(i));return {kind:kind,units:units}}if(kind==="number")return {kind:kind,value:v};return {kind:kind}}
function conversion(label,value){return {[Symbol.toPrimitive]:function(hint){events.push(label+":"+hint);return value}}}
switch(mode){case "join-basic":break;case "join-default":args=[];break;case "join-holes-inherited":receiver=new Array(4);receiver[1]="x";var p=Object.create(Array.prototype);p[2]="P";Object.setPrototypeOf(receiver,p);break;case "join-primitive":receiver="😀";args=["-"];break;case "join-null":receiver=null;break;
case "join-null-order":receiver=null;args=[conversion("separator","|")];break;
case "join-separator-symbol-empty":receiver=[];args=[Symbol("separator")];break;
case "join-element-symbol":receiver=["a",Symbol("element"),"b"];break;
case "join-length-order":receiver={get length(){events.push("length:get");return conversion("length",2)},get 0(){events.push("index:0");return "a"},get 1(){events.push("index:1");return "b"}};args=[conversion("separator","|")];break;
case "join-separator-mutation":receiver=["a","b","c"];args=[{[Symbol.toPrimitive]:function(hint){events.push("separator:"+hint);receiver.length=5;delete receiver[1];receiver[2]="z";receiver[3]="ignored";return "|"}}];break;
case "join-getter-mutation":receiver=["a","b","c"];Object.defineProperty(receiver,"0",{get:function(){events.push("index:0");delete receiver[1];receiver[2]="z";return "a"},configurable:true});break;
case "join-cycle":receiver=["a"];receiver.push(receiver,"b");break;
case "toString-basic":target=Array.prototype.toString;args=[];break;
case "toString-custom-join":target=Array.prototype.toString;receiver={join:function(){"use strict";events.push("join:"+(this===receiver)+":"+arguments.length);return 73}};args=[];break;
case "toString-invalid-join":target=Array.prototype.toString;receiver={join:7};args=[];break;
case "toString-null":target=Array.prototype.toString;receiver=null;args=[];break;
case "join-throw-element":receiver=[conversion("element","a"),{[Symbol.toPrimitive]:function(hint){events.push("throw:"+hint);throw 53}},conversion("unexpected","b")];break;
}
var input=[receiver,target,args];try{pool[op](state,function(){events.push("read:value");return input[consumed++]},function(){throw "unexpected destination"},null,null,[null,null,null,null,"metadata"]);returned=state.R[2]}catch(e){error=e&&e.name?"error:"+e.name:typeof e+":"+String(e)}results.push({opcode:op,mode:mode,events:events,consumed:consumed,result:wire(returned),error:error});}
`

func liveJoinProbes(input, reference, out string) error {
	return liveHandlerProbes(input, reference, out, liveJoinHarness, liveJoinSpecs)
}
func emitLiveJoinFixture(input, reference, out string) error {
	return emitLiveProfiledHandlerFixture(input, reference, out, "livejoin-original.json", liveJoinSpecs, func(source string) bool { _, ok := vm.CompileLiveHandler(source); return ok }, "Original native Array.join/toString through unchanged original apply handler; synthetic sparse/inherited elements, UTF-16, mutation, conversion and callback order, cycle and throws. Whole alternate runtime profiles retained. Not SDK/header completion or arbitrary exotic-object conformance.")
}
