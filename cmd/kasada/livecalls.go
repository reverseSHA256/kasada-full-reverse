package main

// Remaining ips.js handler observations. These execute the unchanged recovered
// functions with labelled, controlled host boundaries; they do not execute a
// browser or claim that the supplied challenge was accepted by a server.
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

const liveCallsHarness = `(function(){
var NativeObject=globalThis.Object,NativeArray=globalThis.Array,NativeMap=globalThis.Map,NativeRegExp=globalThis.RegExp,NativeFunction=globalThis.Function;
var pool={},results=[],events=[],mode="",state,root,subject,list,target,created,swapped,labels,Array=NativeArray,RegExp=NativeRegExp,fetch,s=globalThis;
function label(x,n){labels.set(x,n);return x}
function wire(x){if(x===undefined)return "undefined";if(x===null)return "null";var t=typeof x;if(t!=="object"&&t!=="function")return t+":"+String(x);if(labels.has(x))return labels.get(x);if(x instanceof NativeRegExp)return "regexp:"+NativeRegExp.prototype.toString.call(x);if(x instanceof Error)return "error:"+x.name;return t}
function watchSlots(values,name){return new Proxy(values,{has:function(t,k){events.push("has:"+name+":"+String(k));return Reflect.has(t,k)},get:function(t,k){events.push("get:"+name+":"+String(k));return Reflect.get(t,k)},set:function(t,k,v){events.push("set:"+name+":"+String(k)+":"+wire(v));return Reflect.set(t,k,v)}})}
function snapshotFrame(f){var q=f.R[1];return {pc:wire(f.R[0]),result:wire(f.R[2]),this_value:q?wire(q._):"undefined",parent_scope:q?wire(q.O):"undefined",callee:q?wire(q.T):"undefined",dispatch_key:q?wire(q.I):"undefined",argument_count:f.R[3]?f.R[3].length:0,arguments:NativeArray.prototype.slice.call(f.R,4).map(wire)}}
function run(op,m){mode=m;events=[];labels=new WeakMap();label(globalThis,"global");var parent=label({v:watchSlots(m==="missing-scope"?{}:{5:11},"parent"),O:null,I:"alpha"},"parent-scope"),slotData={};root=label({v:watchSlots(slotData,"child"),O:parent,I:"alpha"},"child-scope");var regs=[17,root,"old-result"];state=label({R:regs,s:new NativeMap([[123,"alpha"],[456,"beta"]])},"state");swapped=[999,root,"swapped-result"];created=undefined;
var args=[],pos=0,outputs=[],outputDetails=[],invokeSnapshots=[],error="",returned;
var props={x:7};if(m==="delete-locked")NativeObject.defineProperty(props,"x",{configurable:false,writable:true,value:7});
subject=label(new Proxy(props,{get:function(t,k){events.push("get:target:"+String(k));if(m==="get-throw")throw 53;return Reflect.get(t,k)},set:function(t,k,v){events.push("set:target:"+String(k)+":"+wire(v));return Reflect.set(t,k,v)},has:function(t,k){events.push("has:target:"+String(k));if(m==="has-throw")throw 53;return Reflect.has(t,k)},deleteProperty:function(t,k){events.push("delete:target:"+String(k));if(m==="delete-throw")throw 53;return Reflect.deleteProperty(t,k)}}),"target-object");
function body(){"use strict";events.push("native-call:"+wire(this)+":"+NativeArray.prototype.map.call(arguments,wire).join(","));if(m==="call-throw")throw 53;if(m==="reenter-swap")state.R=swapped;return 42}
var metadata={X:100,O:parent,I:123},metadataReads=0;
target=label(new Proxy(body,{get:function(t,k,r){events.push("get:function:"+String(k));if(k==="metadata"){metadataReads++;if(m==="vm"||m==="vm-empty"||m==="vm-mapping")return metadata;if(m==="metadata-flips")return metadataReads===1?metadata:{u:null}}if(k==="apply"&&m==="custom-apply")return function(receiver,a){events.push("custom-apply:"+wire(this)+":"+wire(receiver));return 43};return Reflect.get(t,k,r)},apply:function(t,receiver,a){events.push("proxy-call:"+wire(receiver));return Reflect.apply(t,receiver,a)}}),"target-function");metadata.u=target;
list=label(new Proxy(m==="vm-empty"?[]:[31,37],{get:function(t,k,r){events.push("get:arguments:"+String(k));return Reflect.get(t,k,r)}}),"argument-list");
var originalMapGet=state.s.get;state.s.get=function(k){events.push("map-get:"+wire(k));return originalMapGet.call(this,k)};
Array=function(n){events.push("new-array:"+wire(n));return new NativeArray(n)};Array.from=NativeArray.from;
RegExp=function(pattern,flags){events.push("new-regexp:"+wire(pattern)+":"+wire(flags));return new NativeRegExp(pattern,flags)};
fetch=function(path){events.push("fetch:"+wire(path)+":"+wire(this));if(m==="fetch-throw")throw 53;return label({promise:true},"fetch-result")};
function closureRun(frame){events.push("vm-run");invokeSnapshots.push(snapshotFrame(frame));frame.R[2]=42}
function read(){events.push("read:value");if(pos>=args.length)throw "fixture-underflow";var v=args[pos++];if(m==="read-throw"&&pos===args.length)throw 53;if(m==="reader-replaces-regexp")RegExp=function(){events.push("replacement-regexp");return {}};return v}
function raw(){events.push("read:register");if(pos>=args.length)throw "fixture-underflow";return args[pos++]}
function store(n,v){events.push("store:"+wire(v));outputs.push(wire(v));var details=null;if(NativeArray.isArray(v)){details={length:v.length,elements:[]};for(var k=0;k<v.length;k++){var d=NativeObject.getOwnPropertyDescriptor(v,String(k));details.elements.push(d&&"value"in d?wire(d.value):"hole")}}else if(v&&typeof v==="object"){var d=NativeObject.getOwnPropertyDescriptor(v,"sum");if(d&&"value"in d)details={sum:wire(d.value)}}outputDetails.push(details);if(typeof v==="function")created=label(v,"created-function")}
function scope(){events.push("scope");return root}
function prepend(seq){for(var i=0;i<seq.length;i++)switch(seq[i]){case "A":args.push(3);break;case "G":args.push(subject,"x");break;case "P":args.push(subject,"x",23);break;case "L":args.push(5);break}}
switch(op){
case 27:case 155:args=[m==="absent"?"absent":"x",subject];break;
case 151:args=[subject,"x"];break;
case 72:args=["x",subject,"x"];break;case 156:args=["x"];break;
case 34:args=[5,31,7,8,m==="truthy"?1:0,91];break;
case 64:args=[target,7];break;case 97:args=[target,7,9];break;case 163:args=[target,7,9,11];break;case 186:args=[target];break;case 50:args=[target,7,11];break;
case 51:prepend("P");args.push(7,target,list);break;
case 83:prepend("ALP");args.push(7,target,list);break;
case 89:prepend("AP");args.push(7,target,list);break;
case 167:args=[7,target,list];break;
case 173:prepend("GALP");args.push(7,target,list);break;
case 82:args=[100,"named",2];break;case 10:args=[100,"named",2,91];break;case 137:args=[91,100,"named",2];break;
case 103:var ctor=function(){};if(m==="custom-has-instance")NativeObject.defineProperty(ctor,Symbol.hasInstance,{value:function(v){events.push("has-instance:"+wire(this)+":"+wire(v));return true}});var instance=new ctor();label(instance,"instance");ctor=label(new Proxy(ctor,{get:function(t,k,r){events.push("get:constructor:"+String(k));if(m==="has-instance-throw"&&k===Symbol.hasInstance)throw 53;return Reflect.get(t,k,r)}}),"instance-constructor");args=[instance,ctor];break;
case 116:var cons=label(function(a,b){events.push("construct:"+wire(a)+":"+wire(b)+":"+(new.target===cons));if(m==="construct-throw")throw 53;if(m==="construct-return")return label({sum:a+b},"constructed-return");this.sum=a+b},"constructor");var input=[7,9];if(m==="custom-slice")input.slice=function(){events.push("custom-slice");return [11,13]};args=[cons,input];break;
case 122:args=["A",m==="invalid-flags"?"gg":"gi"];break;
case 52:var inherited={inherited:1},enumerated=NativeObject.create(inherited);enumerated.b=2;enumerated[2]=3;enumerated.a=4;args=[new Proxy(enumerated,{ownKeys:function(t){events.push("own-keys");return Reflect.ownKeys(t)},getOwnPropertyDescriptor:function(t,k){events.push("descriptor:"+String(k));if(m==="descriptor-throw")throw 53;return Reflect.getOwnPropertyDescriptor(t,k)},getPrototypeOf:function(t){events.push("get-prototype");return Reflect.getPrototypeOf(t)}})];break;
}
var savedDefine=NativeObject.defineProperty;
if(m==="define-throw")NativeObject.defineProperty=function(){events.push("define-throw");throw 53};
try{returned=pool[op](state,read,store,scope,[subject,[Promise,{}],[],pool],[j,D,h,closureRun,"metadata",raw]);if(created&&m==="invoke-created"){var result=created(7,9);events.push("closure-result:"+wire(result))}}catch(e){error=wire(e)}finally{NativeObject.defineProperty=savedDefine}
var closure=null;if(created){var md=created.metadata;closure={name:created.name,length:created.length,entry:wire(md.X),parent:wire(md.O),self:md.u===created,dispatch_key:wire(md.I)}}
var current=state.R,frameInfo=snapshotFrame(state);
results.push({opcode:op,mode:m,events:events,outputs:outputs,output_details:outputDetails,error:error,returned:wire(returned),active:current===regs?"original":current===swapped?"swapped":"new",frame:frameInfo,original_result:wire(regs[2]),closure:closure,invocations:invokeSnapshots,slot_present:NativeObject.prototype.hasOwnProperty.call(slotData,5),property_present:Reflect.has(props,"x")})}
`

var liveCallSpecs = map[int][]string{
	10: {"normal", "invoke-created", "define-throw"}, 27: {"normal", "absent", "has-throw"}, 34: {"normal", "truthy", "missing-scope"}, 50: {"normal", "fetch-throw", "read-throw", "call-throw"},
	51: {"normal", "vm", "vm-empty", "vm-mapping", "metadata-flips", "custom-apply", "call-throw", "reenter-swap"}, 52: {"normal", "descriptor-throw"}, 64: {"normal", "call-throw"}, 72: {"normal", "get-throw"},
	82: {"normal", "invoke-created", "define-throw"}, 83: {"normal", "vm", "missing-scope", "call-throw"}, 89: {"normal", "vm", "call-throw"}, 97: {"normal", "call-throw"}, 103: {"normal", "custom-has-instance", "has-instance-throw"},
	116: {"normal", "construct-return", "construct-throw", "custom-slice"}, 122: {"normal", "invalid-flags", "reader-replaces-regexp"}, 137: {"normal", "invoke-created", "define-throw"}, 151: {"normal", "delete-locked", "delete-throw"},
	155: {"normal", "absent", "has-throw"}, 156: {"normal", "get-throw"}, 163: {"normal", "call-throw"}, 167: {"normal", "vm", "vm-empty", "metadata-flips", "custom-apply", "call-throw", "reenter-swap"}, 173: {"normal", "vm", "missing-scope", "call-throw"}, 186: {"normal", "call-throw"},
}

func liveCallProbes(input, reference, out string) error {
	return liveHandlerProbes(input, reference, out, liveCallsHarness, liveCallSpecs)
}

func liveHandlerProbes(input, reference, out, harness string, specs map[int][]string) error {
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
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
	var js strings.Builder
	js.WriteString(harness)
	helperHashes := map[string]string{}
	for _, name := range []string{"f", "j", "D", "h"} {
		s, err := liveControlHelper(string(source), name)
		if err != nil {
			return err
		}
		helperHashes[name] = digest([]byte(s))
		js.WriteString(s)
		js.WriteByte('\n')
	}
	count := 0
	for _, h := range original.Handlers {
		cases, ok := specs[h.Opcode]
		if !ok {
			continue
		}
		fmt.Fprintf(&js, "pool[%d]=(%s);\n", h.Opcode, h.Source)
		for _, mode := range cases {
			fmt.Fprintf(&js, "run(%d,%q);\n", h.Opcode, mode)
			count++
		}
	}
	js.WriteString(`var report={results:results};if(typeof __callReport==="function")__callReport(report);else console.log(JSON.stringify(report));})();`)
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	path := filepath.Join(out, "original-calls.js")
	if err = os.WriteFile(path, []byte(js.String()), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := exec.CommandContext(ctx, "node", path).Output()
	if err != nil {
		_ = os.WriteFile(filepath.Join(out, "node.failed-stdout"), result, 0600)
		if failure, ok := err.(*exec.ExitError); ok {
			_ = os.WriteFile(filepath.Join(out, "node.failed-stderr"), failure.Stderr, 0600)
		}
		return fmt.Errorf("original call probes Node: %w; diagnostics retained in %s", err, out)
	}
	if !json.Valid(result) {
		return fmt.Errorf("invalid original call-probe JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), result, 0600); err != nil {
		return err
	}
	goja, err := runGojaReference(js.String())
	if err != nil {
		return fmt.Errorf("original call probes goja: %w", err)
	}
	if err = os.WriteFile(filepath.Join(out, "goja.json"), goja, 0600); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{"source_sha256": digest(source), "reference_sha256": digest(b), "script_sha256": digest([]byte(js.String())), "command": []string{"node", path}, "helper_sha256": helperHashes, "handlers": len(specs), "cases": count, "limitation": "Original source-bound handlers with controlled helper readers and explicit host boundaries (including a VM-run stub for closure probes). No actual bytecode loop, browser fingerprint collection, network request or production completion."})
}
