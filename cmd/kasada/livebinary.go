package main

import (
	"os"
	"path/filepath"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

var liveBinarySpecs = map[int][]string{167: {
	"buffer-empty", "buffer-length", "buffer-fraction", "buffer-negative", "buffer-nan", "buffer-convert", "buffer-symbol", "buffer-slice", "buffer-slice-negative", "buffer-call",
	"u8-empty", "u8-length", "u8-fraction", "u8-negative", "u8-string", "u8-null", "u8-symbol", "u8-list", "u8-arraylike", "u8-arraylike-mutate", "u8-arraylike-throw", "u8-copy", "u8-buffer", "u8-buffer-offset", "u8-buffer-invalid", "u8-iterator", "u8-call",
	"u8-get", "u8-get-negative-zero", "u8-set-index", "u8-set-outside-convert", "u8-define", "u8-define-readonly", "u8-define-invalid", "u8-delete", "u8-extra-key", "u8-set-receiver",
	"u8-set-list", "u8-set-overlap", "u8-set-throw", "u8-set-bounds", "u8-set-negative", "u8-subarray", "u8-subarray-negative", "u8-slice", "u8-fill", "u8-length-receiver", "buffer-length-receiver",
	"encoder-empty", "encoder-undefined", "encoder-null", "encoder-number", "encoder-symbol", "encoder-ascii", "encoder-bmp", "encoder-astral", "encoder-high", "encoder-low", "encoder-high-high-low", "encoder-convert", "encoder-convert-throw", "encoder-receiver", "encoder-encoding", "encoder-shape",
	"into-empty", "into-ascii", "into-zero", "into-astral-short", "into-astral-fit", "into-prefix", "into-surrogate", "into-number", "into-undefined", "into-destination-array", "into-destination-u16", "into-source-convert", "into-source-throw", "into-subarray", "into-receiver", "into-missing",
	"u8-set-source-own-length", "u8-set-infinity", "u8-species-slice-alias", "u8-array-iteration",
	"push-array", "push-frozen", "push-partial", "push-max-safe", "push-array-limit", "push-zero-readonly",
}}

const liveBinaryHarness = `(function(){var pool={},results=[],s=globalThis;
function run(op,mode){
if((mode.indexOf("encoder-")===0||mode.indexOf("into-")===0)&&typeof TextEncoder!=="function"){results.push({opcode:op,mode:mode,available:false,reason:"TextEncoder host unavailable"});return}
var events=[],consumed=0,subject=new Uint8Array([1,2,3,4]),buffer=subject.buffer,destination,receiver,target,args=[],returned,error="";
function wire(v){if(v===undefined)return "undefined";if(v===null)return "null";if(typeof v==="number"){if(v!==v)return "number:NaN";if(Object.is(v,-0))return "number:-0"}if(typeof v==="symbol")return "symbol";if(typeof v!=="object"&&typeof v!=="function")return typeof v+":"+String(v);return typeof v}
function describe(v){if(v instanceof Uint8Array)return {kind:"Uint8Array",values:Array.from(v),length:v.length,byte_length:v.byteLength,byte_offset:v.byteOffset,buffer_length:v.buffer.byteLength,shares_subject_buffer:subject instanceof Uint8Array&&v.buffer===subject.buffer,prototype:Object.getPrototypeOf(v)===Uint8Array.prototype,own:Reflect.ownKeys(v).map(function(k){var d=Object.getOwnPropertyDescriptor(v,k);return {key:wire(k),value:wire(d.value),writable:d.writable,enumerable:d.enumerable,configurable:d.configurable}})};if(v instanceof ArrayBuffer)return {kind:"ArrayBuffer",values:Array.from(new Uint8Array(v)),byte_length:v.byteLength,same_buffer:v===buffer};if(v&&typeof v==="object"){var out=[];for(var k of Reflect.ownKeys(v)){var d=Object.getOwnPropertyDescriptor(v,k);var p={key:wire(k),enumerable:d.enumerable,configurable:d.configurable};if("value"in d)p.value=wire(d.value),p.writable=d.writable;else p.get=wire(d.get),p.set=wire(d.set);out.push(p)}return {kind:"object",own:out}}return wire(v)}
function convert(label,value,throws){return {valueOf:function(){events.push(label+":number");if(throws)throw 53;return value},toString:function(){events.push(label+":string");if(throws)throw 53;return String(value)}}}
receiver=undefined;
switch(mode){
case "push-array":destination=[9];target=Array.prototype.push;receiver=destination;args=[7,8];break;
case "push-frozen":case "push-zero-readonly":destination=[];Object.defineProperty(destination,"length",{writable:false});target=Array.prototype.push;receiver=destination;args=mode==="push-frozen"?[7]:[];break;
case "push-partial":destination={length:0};Object.defineProperty(destination,"1",{value:3,writable:false,enumerable:true,configurable:true});target=Array.prototype.push;receiver=destination;args=[7,8];break;
case "push-max-safe":destination={length:9007199254740991};target=Array.prototype.push;receiver=destination;args=[7];break;
case "push-array-limit":destination=[];destination.length=4294967295;target=Array.prototype.push;receiver=destination;args=[7];break;
case "buffer-empty":target=function(){return new ArrayBuffer()};break;case "buffer-length":target=function(){return new ArrayBuffer(4)};break;case "buffer-fraction":target=function(){return new ArrayBuffer(2.9)};break;case "buffer-negative":target=function(){return new ArrayBuffer(-1)};break;case "buffer-nan":target=function(){return new ArrayBuffer(NaN)};break;case "buffer-convert":target=function(){return new ArrayBuffer(convert("length",3))};break;case "buffer-symbol":target=function(){return new ArrayBuffer(Symbol())};break;case "buffer-call":target=ArrayBuffer;args=[4];break;
case "buffer-slice":target=ArrayBuffer.prototype.slice;receiver=buffer;args=[1,3];break;case "buffer-slice-negative":target=ArrayBuffer.prototype.slice;receiver=buffer;args=[-3,-1];break;
case "u8-empty":target=function(){return new Uint8Array()};break;case "u8-length":target=function(){return new Uint8Array(3)};break;case "u8-fraction":target=function(){return new Uint8Array(2.9)};break;case "u8-negative":target=function(){return new Uint8Array(-1)};break;case "u8-string":target=function(){return new Uint8Array("3")};break;case "u8-null":target=function(){return new Uint8Array(null)};break;case "u8-symbol":target=function(){return new Uint8Array(Symbol())};break;case "u8-list":target=function(){return new Uint8Array([257,-1,2.9,NaN])};break;case "u8-copy":target=function(){return new Uint8Array(subject)};break;
case "u8-arraylike":case "u8-arraylike-mutate":case "u8-arraylike-throw":target=function(){var x={get length(){events.push("length:get");return 3},get 0(){events.push("get:0");if(mode==="u8-arraylike-mutate")delete this[1];return convert("value:0",257)},1:-1,get 2(){events.push("get:2");if(mode==="u8-arraylike-throw")throw 53;return 2.9}};return new Uint8Array(x)};break;
case "u8-buffer":target=function(){return new Uint8Array(buffer)};break;case "u8-buffer-offset":target=function(){return new Uint8Array(buffer,convert("offset",1),convert("length",2))};break;case "u8-buffer-invalid":target=function(){return new Uint8Array(buffer,5)};break;
case "u8-iterator":target=function(){var x={},i=0;x[Symbol.iterator]=function(){events.push("iterator");return {next:function(){events.push("next:"+i);return i++<2?{value:convert("item:"+(i-1),i),done:false}:{done:true}}}};return new Uint8Array(x)};break;
case "u8-call":target=Uint8Array;args=[3];break;
case "u8-get":target=Reflect.get;receiver=Reflect;args=[subject,"1"];break;case "u8-get-negative-zero":target=Reflect.get;receiver=Reflect;args=[subject,"-0"];break;
case "u8-set-index":target=Reflect.set;receiver=Reflect;args=[subject,"1",convert("value",-1)];break;case "u8-set-outside-convert":target=Reflect.set;receiver=Reflect;args=[subject,"9",convert("value",19)];break;
case "u8-define":target=Reflect.defineProperty;receiver=Reflect;args=[subject,"1",{value:257}];break;case "u8-define-readonly":target=Reflect.defineProperty;receiver=Reflect;args=[subject,"1",{writable:false}];break;case "u8-define-invalid":target=Reflect.defineProperty;receiver=Reflect;args=[subject,"9",{value:convert("value",19)}];break;
case "u8-delete":target=Reflect.deleteProperty;receiver=Reflect;args=[subject,"1"];break;case "u8-extra-key":target=Reflect.set;receiver=Reflect;args=[subject,"1.0",19];break;case "u8-set-receiver":destination={};target=Reflect.set;receiver=Reflect;args=[subject,"1",19,destination];break;
case "u8-set-list":target=Uint8Array.prototype.set;receiver=subject;args=[[257,-1],1];break;case "u8-set-overlap":target=Uint8Array.prototype.set;receiver=subject;args=[subject.subarray(0,3),1];break;
case "u8-set-source-own-length":var source=new Uint8Array([19,23]);Object.defineProperty(source,"length",{get:function(){events.push("unexpected:length");return 9}});target=Uint8Array.prototype.set;receiver=subject;args=[source];break;
case "u8-set-infinity":target=Uint8Array.prototype.set;receiver=subject;args=[{get length(){events.push("source:length");return 0}},Infinity];break;
case "u8-species-slice-alias":subject.constructor={[Symbol.species]:function(length){events.push("species:"+length);return new Uint8Array(buffer,1,length)}};target=Uint8Array.prototype.slice;receiver=subject;args=[0,3];break;
case "u8-array-iteration":target=function(){var input=[1,2,3];Object.defineProperty(input,"0",{get:function(){events.push("array:0");input.pop();return convert("array:value",257)}});return new Uint8Array(input)};break;
case "u8-set-throw":target=Uint8Array.prototype.set;receiver=subject;args=[{length:3,0:19,get 1(){events.push("source:1");throw 53},2:23}];break;
case "u8-set-bounds":target=Uint8Array.prototype.set;receiver=subject;args=[{length:5,get 0(){events.push("unexpected:0");return 19}}];break;case "u8-set-negative":target=Uint8Array.prototype.set;receiver=subject;args=[{get length(){events.push("unexpected:length");return 1}},-1];break;
case "u8-subarray":target=Uint8Array.prototype.subarray;receiver=subject;args=[1,3];break;case "u8-subarray-negative":target=Uint8Array.prototype.subarray;receiver=subject;args=[-2];break;case "u8-slice":target=Uint8Array.prototype.slice;receiver=subject;args=[1,3];break;case "u8-fill":target=Uint8Array.prototype.fill;receiver=subject;args=[convert("value",257),1,3];break;
case "u8-length-receiver":target=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),"length").get;receiver={};break;case "buffer-length-receiver":target=Object.getOwnPropertyDescriptor(ArrayBuffer.prototype,"byteLength").get;receiver={};break;
default:
var encoder=new TextEncoder();receiver=encoder;target=TextEncoder.prototype.encode;args=["A"];
switch(mode){case "encoder-empty":args=[];break;case "encoder-undefined":args=[undefined];break;case "encoder-null":args=[null];break;case "encoder-number":args=[137];break;case "encoder-symbol":args=[Symbol()];break;case "encoder-ascii":args=["A\u0000Z"];break;case "encoder-bmp":args=["\u00e9\u20ac\ufeff"];break;case "encoder-astral":args=["\ud83d\ude00"];break;case "encoder-high":args=["\ud800"];break;case "encoder-low":args=["\udc00"];break;case "encoder-high-high-low":args=["\ud800\ud83d\ude00"];break;case "encoder-convert":args=[convert("input",137)];break;case "encoder-convert-throw":args=[convert("input",137,true)];break;case "encoder-receiver":receiver={};args=[convert("unexpected",137)];break;case "encoder-encoding":target=Object.getOwnPropertyDescriptor(TextEncoder.prototype,"encoding").get;args=[];break;case "encoder-shape":target=function(){return TextEncoder.prototype};args=[];break;
default:
target=TextEncoder.prototype.encodeInto;destination=new Uint8Array(6);args=["A",destination];
switch(mode){case "into-empty":args[0]="";break;case "into-ascii":args[0]="ABC";break;case "into-zero":destination=new Uint8Array(0);args=["A",destination];break;case "into-astral-short":destination=new Uint8Array(3);args=["\ud83d\ude00",destination];break;case "into-astral-fit":destination=new Uint8Array(4);args=["\ud83d\ude00",destination];break;case "into-prefix":destination=new Uint8Array(4);args=["A\ud83d\ude00",destination];break;case "into-surrogate":args[0]="\ud800A";break;case "into-number":args[0]=137;break;case "into-undefined":args[0]=undefined;break;case "into-destination-array":destination=[0,0,0];args=["A",destination];break;case "into-destination-u16":destination=new Uint16Array(3);args=["A",destination];break;case "into-source-convert":args[0]=convert("input",137);break;case "into-source-throw":args[0]=convert("input",137,true);break;case "into-subarray":destination=subject.subarray(1,3);args=["Z",destination];break;case "into-receiver":receiver={};args=[convert("unexpected",137),destination];break;case "into-missing":args=[];destination=undefined;break;
}}
}
var input=[receiver,target,args],state={R:[1,{},"old"]};try{pool[op](state,function(){events.push("read:value");return input[consumed++]},function(){throw "unexpected destination"},null,null,[null,null,null,null,"metadata"]);returned=state.R[2];if(mode==="u8-subarray"||mode==="u8-subarray-negative"||mode==="u8-slice")returned[0]=99}catch(e){error=e&&e.name?"error:"+e.name:wire(e)}
results.push({opcode:op,mode:mode,available:true,events:events,consumed:consumed,error:error,result:describe(returned),subject:describe(subject),destination:describe(destination)});
}
`

func liveBinaryProbes(input, reference, out string) error {
	if err := liveHandlerProbes(input, reference, out, liveBinaryHarness, liveBinarySpecs); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(out, "original-calls.js"))
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "frida.js"), append([]byte("function __callReport(report){send(report)}\n"), b...), 0600); err != nil {
		return err
	}
	if err = preprocess(filepath.Join(out, "original-calls.js"), filepath.Join(out, "preprocess")); err != nil {
		return err
	}
	return astRun([]string{filepath.Join(out, "original-calls.js")}, filepath.Join(out, "babel"))
}
func emitLiveBinaryFixture(input, reference, out string) error {
	return emitLiveProfiledHandlerFixture(input, reference, out, "livebinary-original.json", liveBinarySpecs, func(source string) bool { _, ok := vm.CompileLiveHandler(source); return ok }, "Fixed ArrayBuffer/Uint8Array and TextEncoder boundary probes through the exact original handler. TextEncoder is the actual Node host API; goja/QJS unavailability is explicit per case and is not a VM result. Other typed arrays, resizing/detachment/shared memory, arbitrary species/newTarget and browser WebIDL equivalence require separate evidence.")
}
