package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func instrumentNativeCalls(source string) (string, error) {
	const factory = `new Function(r+i(w.slice(0,-1),Y)+"}")()`
	if strings.Count(source, factory) != 1 {
		return "", fmt.Errorf("unique original live handler factory absent")
	}
	return strings.Replace(source, factory, `__liveCompile(r+i(w.slice(0,-1),Y)+"}")`, 1), nil
}

// This is a DERIVED handler experiment, retained separately from unchanged
// handler traces. For builtin apply, forward each original argument-array Get
// exactly once, with the original array as receiver, and log the returned value.
// Custom apply methods keep the original array and explicit unknown elements.
const liveNativePrelude = `
var __nativeFunction=Function,__nativeApply=Function.prototype.apply,__nativeBind=Function.prototype.bind,__nativeReflectApply=Reflect.apply,__nativeReflectConstruct=Reflect.construct,__nativeReflectGet=Reflect.get,__nativeProxy=Proxy;
__live.originalSources=new WeakMap();__live.nativeCalls=[];__live.nativeCallCount=0;__live.nativeCallStack=[];__live.compilations=[];
var __nativeU8=Uint8Array,__nativeABView=ArrayBuffer.isView,__nativeABLength=Object.getOwnPropertyDescriptor(ArrayBuffer.prototype,"byteLength").get,__nativeTA=Object.getPrototypeOf(Uint8Array.prototype),__nativeTABuffer=Object.getOwnPropertyDescriptor(__nativeTA,"buffer").get,__nativeTAOffset=Object.getOwnPropertyDescriptor(__nativeTA,"byteOffset").get,__nativeTALength=Object.getOwnPropertyDescriptor(__nativeTA,"byteLength").get,__nativeDVBuffer=Object.getOwnPropertyDescriptor(DataView.prototype,"buffer").get,__nativeDVOffset=Object.getOwnPropertyDescriptor(DataView.prototype,"byteOffset").get,__nativeDVLength=Object.getOwnPropertyDescriptor(DataView.prototype,"byteLength").get;
__live.binaryCaptures=[];__live.boundTargets=new WeakMap();__live.nativeIntrinsics={apply:__liveSnapshot(__nativeApply),bind:__liveSnapshot(__nativeBind)};
function __liveBinary(value,event,key){if(value===null||typeof value!=="object")return;try{var buffer,offset=0,length;if(__nativeABView(value)){try{buffer=__nativeReflectApply(__nativeTABuffer,value,[]);offset=__nativeReflectApply(__nativeTAOffset,value,[]);length=__nativeReflectApply(__nativeTALength,value,[])}catch(e){buffer=__nativeReflectApply(__nativeDVBuffer,value,[]);offset=__nativeReflectApply(__nativeDVOffset,value,[]);length=__nativeReflectApply(__nativeDVLength,value,[])}}else{length=__nativeReflectApply(__nativeABLength,value,[]);buffer=value}if(length>1048576){__live.binaryCaptures.push({call_id:event.id,key:key,object:__liveSnapshot(value),bytes_length:length,truncated:true});return}var view=new __nativeU8(buffer,offset,length),bytes=[];for(var i=0;i<length;i++)bytes.push(view[i]);__live.binaryCaptures.push({call_id:event.id,key:key,object:__liveSnapshot(value),bytes:bytes,bytes_length:length})}catch(e){}}
function __liveCompile(factory){var derived=factory.replace(/n\.R\[2\]=([a-zA-Z_$]+)\.apply\(([a-zA-Z_$]+),([a-zA-Z_$]+)\)/g,"n.R[2]=__liveApply($1,$2,$3)").replace(/a\(n,v\((i,o,r|i,o|i|)\)\)/g,"a(n,__liveDirect(v,[$1]))").replace(/new\(Function\.bind\.apply\(v,i\)\)/g,"__liveConstruct(__liveApply(Function.bind,v,i))");var fn=(new __nativeFunction(derived))();var original=factory.slice(7);__live.originalSources.set(fn,original);if(derived!==factory)__live.compilations.push({original:original,derived:derived.slice(7)});return fn}
function __liveCallEvent(target,receiver,mode){var step=__live.stack[__live.stack.length-1];if(!step||__live.sealed)return null;return {id:++__live.nativeCallCount,parent:__live.nativeCallStack.length?__live.nativeCallStack[__live.nativeCallStack.length-1]:null,sequence:step.sequence,pc:step.pc,frame_id:step.frame_id,mode:mode,target:__liveSnapshot(target),receiver:__liveSnapshot(receiver),argument_reads:[]}}
function __liveForwardArgs(args,event,field,onValue){if(args===null||typeof args!=="object"&&typeof args!=="function")return args;event[field]=[];return new __nativeProxy(args,{get:function(t,p){var value=__nativeReflectGet(t,p,t);event[field].push({key:typeof p==="string"?p:null,value:__liveSnapshot(value)});if(p!=="length")__liveBinary(value,event,field+":"+String(p));return onValue?onValue(p,value):value}})}
function __liveApply(target,receiver,args){var method=target.apply,event=__liveCallEvent(target,receiver,method===__nativeApply?"builtin-apply":"custom-apply"),forward=args;if(event){event.argument_array=__liveSnapshot(args);__live.nativeCallStack.push(event.id);if(method===__nativeApply){if(target===__nativeApply){event.effective_target=__liveSnapshot(receiver);forward=__liveForwardArgs(args,event,"argument_reads",function(p,value){if(p==="0")event.effective_receiver=__liveSnapshot(value);if(p==="1")return __liveForwardArgs(value,event,"effective_argument_reads");return value})}else forward=__liveForwardArgs(args,event,"argument_reads")}}try{var result=__nativeReflectApply(method,target,[receiver,forward]);if(event){event.result=__liveSnapshot(result);if(target===__nativeBind&&method===__nativeApply&&typeof result==="function"){var bound=[];for(var read of event.argument_reads){var index=Number(read.key);if(read.key!=="length"&&index>=1)bound.push({key:String(index-1),value:read.value})}__live.boundTargets.set(result,{target:__liveSnapshot(receiver),arguments:bound})}}return result}catch(error){if(event)event.thrown=__liveSnapshot(error);throw error}finally{if(event){__live.nativeCallStack.pop();__live.nativeCalls.push(event)}}}
function __liveConstruct(target){var event=__liveCallEvent(target,undefined,"construct");if(event){__live.nativeCallStack.push(event.id);var bound=__live.boundTargets.get(target);if(bound){event.effective_target=bound.target;event.effective_argument_reads=bound.arguments}}try{var result=__nativeReflectConstruct(target,[]);if(event)event.result=__liveSnapshot(result);return result}catch(error){if(event)event.thrown=__liveSnapshot(error);throw error}finally{if(event){__live.nativeCallStack.pop();__live.nativeCalls.push(event)}}}
function __liveDirect(target,args){var event=__liveCallEvent(target,undefined,"direct");if(event){__live.nativeCallStack.push(event.id);for(var i=0;i<args.length;i++){event.argument_reads.push({key:String(i),value:__liveSnapshot(args[i])});__liveBinary(args[i],event,"direct:"+i)}}try{var result=__nativeReflectApply(target,undefined,args);if(event)event.result=__liveSnapshot(result);return result}catch(error){if(event)event.thrown=__liveSnapshot(error);throw error}finally{if(event){__live.nativeCallStack.pop();__live.nativeCalls.push(event)}}}
`

func nativeCallProbes(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := liveTracePrelude + liveValuesPrelude + liveNativePrelude + `
__live.stack.push({sequence:0,pc:0,frame_id:1});
function run(hooked,kind){var log=[],receiver={},sentinel={},args,target;
function invoke(t,r,a){return hooked?__liveApply(t,r,a):t.apply(r,a)}
target=function(a,b){log.push("target:"+(this===receiver)+":"+a+":"+b);return a+b};
args={get length(){log.push("length:"+(this===args));return {valueOf:function(){log.push("length-number");return 2}}},get 0(){log.push("zero:"+(this===args));return 7},get 1(){log.push("one:"+(this===args));return 9}};
if(kind==="proxy"){var base=args;args=new Proxy(base,{get:function(t,p,r){log.push("proxy:"+String(p)+":"+(r===args));return Reflect.get(t,p,r)}})}
if(kind==="custom"){var original=args;Object.defineProperty(target,"apply",{get:function(){log.push("apply-get");return function(r,a){log.push("custom:"+(this===target)+":"+(a===original));return 13}}})}
if(kind==="get-throws")args={get length(){log.push("throw-length");throw sentinel}};
if(kind==="target-throws")target=function(){log.push("throw-target");throw sentinel};
if(kind==="null")args=null;
if(kind==="undefined")args=undefined;
if(kind==="inherited"){args=Object.create({get 0(){log.push("inherited:"+(this===args));return 3}});args.length=2;args[1]=4}
if(kind==="mutating"){var second=2;args={length:2,get 0(){log.push("mutate");second=5;return 1},get 1(){log.push("second:"+second);return second}}}
if(kind==="nested-apply"){try{return {result:invoke(__nativeApply,target,[receiver,args]),log:log}}catch(e){return {error:e===sentinel,log:log}}}
if(kind==="binary"){args=[new Uint8Array([7,9])];target=function(a){log.push("binary:"+(a instanceof Uint8Array));return a[0]+a[1]}}
if(kind==="fake-buffer"){args=[{get buffer(){log.push("unexpected-buffer-get");throw sentinel},get byteLength(){log.push("unexpected-length-get");throw sentinel}}];target=function(a){log.push("fake-target");return 17}}
if(kind.indexOf("construct-")===0){var ctor=function(a,b){log.push("new-target:"+(new.target===ctor));if(kind==="construct-throws")throw sentinel;if(kind==="construct-return")return {total:a+b};this.total=a+b};if(kind==="construct-proxy"){var originalCtor=ctor;ctor=new Proxy(originalCtor,{get:function(t,p,r){log.push("ctor-get:"+String(p));return Reflect.get(t,p,r)},construct:function(t,a,nt){log.push("proxy-new:"+(nt===ctor));return Reflect.construct(t,a,nt)}})}try{var list=[undefined,7,9],instance=hooked?__liveConstruct(__liveApply(Function.bind,ctor,list)):new(Function.bind.apply(ctor,list));return {result:instance.total,log:log}}catch(e){return {error:e===sentinel,log:log}}}
if(kind==="direct-strict"){target=function(a){"use strict";log.push("direct:"+(this===undefined));return a};try{return {result:hooked?__liveDirect(target,[19]):target(19),log:log}}catch(e){return {error:e===sentinel,log:log}}}
if(kind==="direct-proxy"){target=new Proxy(function(a){return a},{apply:function(t,r,a){log.push("direct-proxy:"+(r===undefined)+":"+a[0]);return 23}});try{return {result:hooked?__liveDirect(target,[19]):target(19),log:log}}catch(e){return {error:e===sentinel,log:log}}}
try{var result=invoke(target,receiver,args);return {result:Number.isNaN(result)?"nan":result,log:log}}catch(e){return {error:e===sentinel,log:log}}
}
var report=[];["getters","proxy","custom","get-throws","target-throws","null","undefined","inherited","mutating","nested-apply","binary","fake-buffer","direct-strict","direct-proxy","construct-basic","construct-return","construct-throws","construct-proxy"].forEach(function(kind){var original=run(false,kind),derived=run(true,kind);report.push({kind:kind,original:original,derived:derived,matches:JSON.stringify(original)===JSON.stringify(derived)})});console.log(JSON.stringify(report));`
	path := filepath.Join(out, "native-call-probes.js")
	if err := os.WriteFile(path, []byte(script), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "node", path).Output()
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "original-comparison.json"), b, 0600); err != nil {
		return err
	}
	var r []struct {
		Kind    string
		Matches bool
	}
	if err = json.Unmarshal(b, &r); err != nil {
		return err
	}
	for _, c := range r {
		if !c.Matches {
			return fmt.Errorf("native hook changes observed effects: %s", c.Kind)
		}
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{"cases": len(r), "mismatches": 0, "script_sha256": digest([]byte(script)), "result_sha256": digest(b), "authority": "paired original native invocation and derived call-boundary logger on synthetic inputs; not a full SDK equivalence proof"})
}
