package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

var liveCipherModuleSpecs = map[int][]string{167: {
	"compile", "compile-body-convert", "compile-empty-param", "compile-symbol-param", "compile-body-throw", "factory", "exports", "factory-identities",
	"read-basic", "read-second", "read-negative", "read-arraylike", "read-string", "read-index-convert", "read-getters", "read-convert-order", "read-mutate", "read-symbol", "read-throw",
	"chain", "chain-key-getters", "chain-key-string", "chain-input-order", "chain-output-setter", "chain-output-throw", "chain-index-convert",
	"encrypt", "encrypt-empty", "encrypt-typed", "encrypt-length-getters", "encrypt-length-object", "encrypt-key-length-object", "encrypt-short-key", "encrypt-short-iv", "encrypt-key-string", "encrypt-key-convert", "encrypt-message-convert", "encrypt-message-mutate", "encrypt-message-throw",
	"ceil-get-mutate", "ceil-call-mutate", "push-get", "push-get-mutate", "push-throw", "splice-get", "splice-throw", "error-replaced",
}}

const liveCipherModuleHarness = `(function(){var pool={},results=[],s=globalThis,moduleBody=MODULE_BODY,savePush=Array.prototype.push,saveSplice=Array.prototype.splice,saveCeil=Object.getOwnPropertyDescriptor(Math,"ceil"),saveError=globalThis.Error;
function run(op,mode){var events=[],consumed=0,returned,error="",errorMessage="",extra=null,compiled=new Function(moduleBody),factory=compiled(),exports=factory(),target,receiver=undefined,args=[],destination,key=new Array(16).fill(0),iv=new Array(8).fill(0),message=[3,20,37,54,71,88,105,122,139];
function log(v){savePush.call(events,v)}
function wire(v){if(v===undefined)return "undefined";if(v===null)return "null";if(typeof v==="number"&&Object.is(v,-0))return "number:-0";if(typeof v!=="object"&&typeof v!=="function")return typeof v+":"+String(v);return typeof v}
function props(o){return Reflect.ownKeys(o).map(function(k){var d=Object.getOwnPropertyDescriptor(o,k),p={key:wire(k),enumerable:d.enumerable,configurable:d.configurable};if("value"in d)p.value=wire(d.value),p.writable=d.writable;else p.get=wire(d.get),p.set=wire(d.set);return p})}
function describe(v){if(typeof v==="function")return {kind:"function",name:v.name,length:v.length,source:Function.prototype.toString.call(v),function_prototype:Object.getPrototypeOf(v)===Function.prototype,own:props(v),prototype_constructor:v.prototype&&v.prototype.constructor===v};if(Array.isArray(v))return {kind:"array",length:v.length,own:props(v),values:Array.from(v).map(describe)};if(v&&typeof v==="object")return {kind:"object",own:props(v)};return wire(v)}
function convert(label,value,throws){return {[Symbol.toPrimitive]:function(h){log(label+":"+h);if(throws)throw 53;return value}}}
function watch(o,k,label,body){Object.defineProperty(o,String(k),{get:function(){log(label);return body()},enumerable:true,configurable:true})}
target=exports[0];args=[key,iv,message];
switch(mode){
case "compile":target=Function;args=[moduleBody];break;
case "compile-body-convert":target=Function;args=[convert("body",moduleBody)];break;
case "compile-empty-param":target=Function;args=[convert("param",""),convert("body",moduleBody)];break;
case "compile-symbol-param":target=Function;args=[Symbol("p"),convert("unexpected:body",moduleBody)];break;
case "compile-body-throw":target=Function;args=[convert("body",moduleBody,true)];break;
case "factory":target=compiled;args=[];break;
case "exports":case "factory-identities":target=factory;args=[];break;
case "read-basic":case "read-second":case "read-negative":case "read-arraylike":case "read-string":case "read-index-convert":case "read-getters":case "read-convert-order":case "read-mutate":case "read-symbol":case "read-throw":
 target=exports[2];message=[1,2,3,4,5,6,7,8,9];args=[message,mode==="read-second"?1:0];
 if(mode==="read-negative"){args[1]=-1;message[-8]=3}
 if(mode==="read-arraylike"){message={0:257,1:-1,2:"3",3:4,4:5,length:8};args[0]=message}
 if(mode==="read-string")args[0]="12345678";
 if(mode==="read-index-convert")args[1]=convert("index",0);
 if(mode==="read-getters")for(let j=0;j<8;j++)watch(message,j,"get:"+j,function(){return j+1});
 if(mode==="read-convert-order"){message[0]=convert("zero",1);watch(message,1,"get:1",function(){return 2});message[2]=convert("two",3)}
 if(mode==="read-mutate")watch(message,0,"get:0",function(){message[1]=99;return 1});
 if(mode==="read-symbol"){message[0]=Symbol("v");watch(message,1,"unexpected:get:1",function(){return 2})}
 if(mode==="read-throw")watch(message,2,"throw:2",function(){throw 53});
 break;
case "chain":case "chain-key-getters":case "chain-key-string":case "chain-input-order":case "chain-output-setter":case "chain-output-throw":case "chain-index-convert":
 target=exports[1];destination=[];var previous=[0,0],pair=[1,2];args=[key,previous,pair,destination,0];
 if(mode==="chain-key-getters")for(let j=0;j<4;j++)watch(key,j,"key:"+j,function(){return j});
 if(mode==="chain-key-string")key[0]="4";
 if(mode==="chain-input-order"){watch(previous,0,"previous:0",function(){return convert("previous-value",0)});watch(previous,1,"previous:1",function(){return 0});watch(pair,0,"pair:0",function(){return convert("pair-value",1)});watch(pair,1,"pair:1",function(){return 2})}
 if(mode==="chain-output-setter"||mode==="chain-output-throw"){destination={};args[3]=destination;Object.defineProperty(destination,"1",{set:function(v){log("set:1:"+v);if(mode==="chain-output-throw")throw 53},enumerable:true,configurable:true})}
 if(mode==="chain-index-convert")args[4]=convert("index",0);
 break;
case "encrypt-empty":message=[];args[2]=message;break;
case "encrypt-typed":key=new Uint8Array(key);iv=new Uint8Array(iv);message=new Uint8Array(message);args=[key,iv,message];break;
case "encrypt-length-getters":key=Object.assign({},key);iv=Object.assign({},iv);message=Object.assign({},message);watch(key,"length","key:length",function(){return 16});watch(iv,"length","iv:length",function(){return 8});watch(message,"length","message:length",function(){return 9});args=[key,iv,message];break;
case "encrypt-length-object":message=Object.assign({},message);watch(message,"length","message:length",function(){return convert("length",9)});args[2]=message;break;
case "encrypt-key-length-object":key=Object.assign({},key);key.length=convert("unexpected:key-length",16);args[0]=key;break;
case "encrypt-short-key":case "error-replaced":key.length=15;break;
case "encrypt-short-iv":iv.length=7;break;
case "encrypt-key-string":key[0]="4";break;
case "encrypt-key-convert":key[0]=convert("key-zero",4);break;
case "encrypt-message-convert":message[0]=convert("message-zero",3);watch(message,1,"message:1",function(){return 20});break;
case "encrypt-message-mutate":watch(message,0,"message:0",function(){message[1]=99;return 3});break;
case "encrypt-message-throw":watch(message,0,"message:0",function(){throw 53});break;
}
if(mode==="ceil-get-mutate")Object.defineProperty(Math,"ceil",{configurable:true,get:function(){log("ceil:get");message.length=1;return saveCeil.value}});
if(mode==="ceil-call-mutate")Math.ceil=function(v){log("ceil:call:"+v);message[0]=77;return saveCeil.value(v)};
if(mode==="push-get"||mode==="push-get-mutate"||mode==="push-throw")Object.defineProperty(Array.prototype,"push",{configurable:true,get:function(){log("push:get:"+this.length);if(mode==="push-throw")throw 53;if(mode==="push-get-mutate")message.length=0;return function(){log("push:call");return savePush.apply(this,arguments)}}});
if(mode==="splice-get")Object.defineProperty(Array.prototype,"splice",{configurable:true,get:function(){log("splice:get");return saveSplice}});
if(mode==="splice-throw")Array.prototype.splice=function(){log("splice:throw");throw 53};
if(mode==="error-replaced")globalThis.Error=function(message){log("Error:"+message);return {name:"Custom",message:message}};
var input=[receiver,target,args],state={R:[1,{},"old"]};try{pool[op](state,function(){log("read:value");return input[consumed++]},function(){throw "unexpected destination"},null,null,[null,null,null,null,"metadata"]);returned=state.R[2]}catch(e){error=e&&e.name?"error:"+e.name:wire(e);if(e&&e.message!==undefined)errorMessage=String(e.message)}finally{Object.defineProperty(Array.prototype,"push",{value:savePush,writable:true,enumerable:false,configurable:true});Object.defineProperty(Array.prototype,"splice",{value:saveSplice,writable:true,enumerable:false,configurable:true});Object.defineProperty(Math,"ceil",saveCeil);globalThis.Error=saveError}
if(mode==="factory-identities"&&returned){var other=factory();extra={array_fresh:other!==returned,functions_fresh:other.every(function(f,i){return f!==returned[i]}),functions_distinct:returned[0]!==returned[1]&&returned[1]!==returned[2]&&returned[0]!==returned[2]}}
results.push({opcode:op,mode:mode,events:events,consumed:consumed,result:describe(returned),error:error,error_message:errorMessage,destination:destination?describe(destination):"undefined",message:typeof message==="object"?props(message):wire(message),extra:extra});
}
`

func liveCipherModuleProbes(input, reference, unitsPath, out string) error {
	b, err := os.ReadFile(unitsPath)
	if err != nil {
		return err
	}
	var units []uint16
	if err = json.Unmarshal(b, &units); err != nil {
		return err
	}
	body := vm.UTF16String(units)
	if digest([]byte(body)) != "19fe8f18d919b1b13b1abe5e7c805c00639ef81a54b5e4eba6407a88a1396c38" {
		return fmt.Errorf("unverified cipher module source")
	}
	encoded, _ := json.Marshal(body)
	harness := strings.Replace(liveCipherModuleHarness, "MODULE_BODY", string(encoded), 1)
	if err = liveHandlerProbes(input, reference, out, harness, liveCipherModuleSpecs); err != nil {
		return err
	}
	b, err = os.ReadFile(filepath.Join(out, "original-calls.js"))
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

func emitLiveCipherModuleFixture(input, reference, out string) error {
	return emitLiveProfiledHandlerFixture(input, reference, out, "liveciphermodule-original.json", liveCipherModuleSpecs, func(source string) bool { _, ok := vm.CompileLiveHandler(source); return ok }, "Exact original apply handler around the dynamically compiled original cipher factory. Full recorded Node observations are the Go baseline; all other runtime profiles remain separately retained. Synthetic inputs exercise object/coercion order and mutable builtins. This does not establish application key/IV/message provenance, complete dynamic JavaScript compilation or headers.")
}
