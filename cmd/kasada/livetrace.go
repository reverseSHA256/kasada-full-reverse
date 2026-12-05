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

func instrumentLive(source string, limit int) (string, error) {
	const entry = "m(I)})();"
	const dispatch = "i=u[t[e.R[0]++]];"
	if strings.Count(source, entry) != 1 || strings.Count(source, dispatch) != 1 || strings.Count(source, "var N=i(e,X,B,f,n,r);") != 1 {
		return "", fmt.Errorf("unsupported live dispatch wrapper")
	}
	source = strings.Replace(source, dispatch, fmt.Sprintf(liveDispatchTemplate, limit), 1)
	source = strings.Replace(source, "var N=i(e,X,B,f,n,r);", `var __entryRegs=e.R,__handlerDone=false;__live.stack.push(__step);var N;try{N=i(e,X,B,f,n,r);__handlerDone=true}finally{__live.stack.pop();if(__step){__step.next_pc=e.R[0];__step.handler_threw=!__handlerDone;if(__live.captureValues&&__live.callHandlers[__step.handler_id]){__step.frame_switched=e.R!==__entryRegs;if(__handlerDone&&!__step.frame_switched)__step.call_result=__liveSnapshot(e.R[2])}__live.completed.push(__step);__live.completedTotal++;if(__live.completed.length>=10000&&typeof __liveCheckpoint==="function")__liveCheckpoint()}}`, 1)
	wrappers := `
var __readTag=X,__readRaw=G,__store=B;
X=function(e){var step=__live.stack[__live.stack.length-1],pc=e.R[0],value,ok=false;try{value=__readTag(e);ok=true;return value}finally{if(step){var read={kind:"value",pc:pc,end:e.R[0]};if(__live.captureValues){read.threw=!ok;if(ok)read.observed=__liveSnapshot(value)}step.reads.push(read)}}};
G=function(e){var step=__live.stack[__live.stack.length-1],pc=e.R[0],value,ok=false;try{value=__readRaw(e);ok=true;return value}finally{if(step){var read={kind:"register",pc:pc,end:e.R[0]};if(__live.captureValues){read.threw=!ok;if(ok)read.observed=__liveSnapshot(value)}step.reads.push(read)}}};
B=function(e,value){var step=__live.stack[__live.stack.length-1],pc=e.R[0];try{return __store(e,value)}finally{if(step){var read={kind:"destination",pc:pc,end:e.R[0]};if(__live.captureValues)read.observed=__liveSnapshot(value);step.reads.push(read)}}};
`
	return strings.Replace(source, entry, wrappers+entry, 1), nil
}

const liveDispatchTemplate = `
var __step=null;
if(!__live.sealed){
 if(__live.stepCount>=%d){
  __live.truncated=true;
  if(!__live.limitExported&&typeof __liveCheckpoint==="function"){__live.limitExported=true;__liveCheckpoint()}
  throw new Error("controlled trace limit")
 }
 __step={sequence:__live.stepCount++,pc:e.R[0],opcode:t[e.R[0]],reads:[]};
 if(__live.keepSteps)__live.steps.push(__step)
}
i=u[t[e.R[0]++]];
if(__step){
 var __id=__live.ids.get(i);
 if(__id===undefined){
  __id=__live.handlers.length;__live.ids.set(i,__id);
  var __source=__live.originalSources&&__live.originalSources.get(i)||Function.prototype.toString.call(i);
  __live.handlers.push(__source);__live.callHandlers[__id]=__source.indexOf("else n.R[2]=")>=0
 }
 __step.handler_id=__id;
 if(__live.captureValues){
  __step.frame_id=__liveSnapshot(e.R).id;
  __step.scope_id=__liveSnapshot(e.R[1]).id;
  if(!__live.frameSeen.has(e.R)){__live.frameSeen.add(e.R);__live.frames.push(__liveDescribeFrame(e.R,__step.pc))}
 }
}
`

const liveTracePrelude = `var __live={steps:[],stepCount:0,keepSteps:true,completed:[],completedTotal:0,chunkIndex:0,stack:[],handlers:[],callHandlers:[],ids:new WeakMap(),network:[],failure:null,truncated:false};`

// Snapshot only primitive values and opaque identity. Never enumerate objects,
// call toString/valueOf, inspect properties or invoke getters for telemetry.
const liveValuesPrelude = `
__live.captureValues=true;__live.strings=[];__live.stringMap=new Map();__live.stringCursor=0;__live.objects=new WeakMap();__live.objectCount=0;__live.frameSeen=new WeakSet();__live.frames=[];__live.frameCursor=0;__live.entryFunctions=new Map();
__live.functionSources=[];__live.functionSourceMap=new Map();__live.functionRecords=[];__live.functionSourceCursor=0;var __liveNativeToString=Function.prototype.toString,__liveNativeReflectApply=Reflect.apply;
function __liveSnapshot(value){var type=typeof value;if(value===null)return {type:"null"};if(type==="object"||type==="function"){var id=__live.objects.get(value);if(id===undefined){id=++__live.objectCount;__live.objects.set(value,id);if(type==="function"){var source=__liveNativeReflectApply(__liveNativeToString,value,[]),sourceID=__live.functionSourceMap.get(source);if(sourceID===undefined){sourceID=__live.functionSources.length;__live.functionSourceMap.set(source,sourceID);var sourceUnits=[];for(var j=0;j<source.length;j++)sourceUnits.push(source.charCodeAt(j));__live.functionSources.push(sourceUnits)}__live.functionRecords.push({id:id,source_id:sourceID})}}return {type:type,id:id}}if(type==="string"){var id=__live.stringMap.get(value);if(id===undefined){id=__live.strings.length;__live.stringMap.set(value,id);var units=[];for(var i=0;i<value.length;i++)units.push(value.charCodeAt(i));__live.strings.push(units)}return {type:type,id:id}}if(type==="number"){if(value!==value)return {type:type,special:"nan"};if(value===Infinity)return {type:type,special:"infinity"};if(value===-Infinity)return {type:type,special:"-infinity"};if(value===0&&1/value===-Infinity)return {type:type,special:"-0"};return {type:type,value:value}}if(type==="boolean")return {type:type,value:value};return {type:type}}
var __liveOwnDescriptor=Object.getOwnPropertyDescriptor;
function __liveDescribeFrame(regs,pc){var scope=regs[1],frame={id:__liveSnapshot(regs).id,scope_id:__liveSnapshot(scope).id,entry_pc:pc,argument_object:__liveSnapshot(regs[3]),initial_registers:[],probe:__live.probeActive};if(scope!==null&&(typeof scope==="object"||typeof scope==="function")){for(var pair of [["T","callee"],["R","parent"],["O","parent_scope"],["v","scope_slots"]]){var desc=__liveOwnDescriptor(scope,pair[0]);if(desc&&"value"in desc){frame[pair[1]]=__liveSnapshot(desc.value);if(pair[0]==="T"&&typeof desc.value==="function")__live.entryFunctions.set(pc,desc.value)}}}for(var i=4;i<regs.length&&i<68;i++){var desc=__liveOwnDescriptor(regs,String(i));if(desc&&"value"in desc)frame.initial_registers.push({register:i,value:__liveSnapshot(desc.value)})}frame.register_snapshot_capped=regs.length>68;return frame}
`

// Node provides a controlled bootstrap trace. Browser dependencies remain
// explicit failures; the network fixture never sends target traffic.
func traceLive(input, out string) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	source, err := instrumentLive(string(b), 20000)
	if err != nil {
		return err
	}
	end := `
try{m(I)}catch(error){__live.failure={type:typeof error,name:error&&error.name||null,limit:error&&error.message==="controlled trace limit"}};
__live.final_pc=I.R&&I.R[0];__live.permutation=u[Infinity].slice();delete __live.stack;delete __live.completed;console.log(JSON.stringify(__live));})();`
	source = strings.Replace(source, "m(I)})();", end, 1)
	prefix := liveTracePrelude + `globalThis.fetch=function(){__live.network.push({api:"fetch",blocked:true});return Promise.resolve({ok:false,status:503,text:function(){return Promise.resolve("")}})};var KPSDK={now:function(){return 0}};var window=globalThis;globalThis.window=globalThis;`
	code := prefix + source
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	path := filepath.Join(out, "original-trace.js")
	if err = os.WriteFile(path, []byte(code), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", path)
	result, err := cmd.Output()
	if err != nil {
		if e, ok := err.(*exec.ExitError); ok {
			return fmt.Errorf("live reference trace: %w: %s", err, e.Stderr)
		}
		return err
	}
	var report map[string]any
	if err = json.Unmarshal(result, &report); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "original-trace.json"), result, 0600); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{"source_sha256": digest(b), "script_sha256": digest([]byte(code)), "result_sha256": digest(result), "steps": len(report["steps"].([]any)), "failure": report["failure"], "authority": "original full VM bootstrap under Node host APIs with blocked fetch fixture; not a browser-complete application run"})
}
