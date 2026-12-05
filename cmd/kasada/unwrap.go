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

// Unwrap the original live decoder and encrypted handler Proxy without calling
// the application entrypoint. This is a reference experiment, not Go VM logic.
func unwrapLive(input, out string) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	const tail = "m(I)})();"
	if strings.Count(string(b), tail) != 1 {
		return fmt.Errorf("unsupported live wrapper: unique entry invocation absent")
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	probe := `var report={program:t,table:P,handlers:[],errors:[]};
var permutation=u[Infinity];report.permutation=permutation;
// Recover the delayed numeric Proxy key from the original decoder's first
// encrypted handler. Candidate keys are derived from plausible JS first units,
// then checked by the ORIGINAL Proxy/new Function on every failed handler.
var __keyCandidates=[],__prefixSource=SOURCE_PROXY;
var __proxyNode=__prefixSource.match(/new Proxy\(("(?:[^"\\]|\\.)*")\.split\("([^"\\]*)"\)/);
if(__proxyNode){
 var __encoded=JSON.parse(__proxyNode[1]).split(__proxyNode[2]);
 var __alphabet="qa1euBgZbTJIfL0Ontk7Cdhv4XDip2NoS8UVY5rwyz3xQH6jAWF9RsGmMKPlE";
 var __first=__encoded.filter(function(s){return s.slice(-1)===__alphabet[1]})[0];
 if(__first){var __raw=d(__first.slice(0,-1),__alphabet,46);"var aenioufrt;({!0123456789".split("").forEach(function(ch){__keyCandidates.push(__raw[0]^ch.charCodeAt(0))})}
}
report.key_trials=[];
for(var __k of __keyCandidates){try{u[NaN](__k);var __ok=0;for(var __op=0;__op<189;__op++){try{u[__op];__ok++}catch(e){}}report.key_trials.push({key:__k,valid:__ok});if(__ok===189){report.handler_key=__k;break}}catch(e){}}
for(var index=0;index<189;index++){try{var fn=u[index];report.handlers.push({opcode:index,source:Function.prototype.toString.call(fn)})}catch(error){report.errors.push({opcode:index,error:String(error)})}}
report.tag_probes=[];
for(var __tag of g){try{var __ptr=[0],__value=U([__tag,1,65,0,0],__ptr,g);report.tag_probes.push({tag:__tag,type:typeof __value,value:String(__value),consumed:__ptr[0]})}catch(error){report.tag_probes.push({tag:__tag,error:String(error)})}}
report.reader_probes=[];
for(var __index=0;__index<189;__index++)for(var __mode=0;__mode<3;__mode++){
 var __reads=[],__effects=[],__registers=[0],__state={R:__registers,s:new Map()},__operand;
 __operand=new Proxy(function(){return 1},{get:function(t,key){if(key===Symbol.toPrimitive)return function(){return 1};if(key==="length")return 1;if(key==="__metadata")return undefined;if(key===Symbol.iterator)return undefined;if(key==="1")__effects.push({kind:"property_get",read_count:__reads.length});return Reflect.get(t,key)},set:function(t,key,value,receiver){if(key==="1")__effects.push({kind:"property_set",read_count:__reads.length});return Reflect.set(t,key,value,receiver)},has:function(){return true}});
 var __slots=__index===86?{}:new Proxy({},{has:function(){return true},get:function(){return __operand},set:function(){return true}});
 var __scope={v:__slots,T:__operand,_:__operand,O:undefined,R:[0],I:undefined};__registers[1]=__scope;__registers[2]=__operand;__registers[3]=[];
 function __tagged(n){__reads.push("value");n.R[0]++;if(__index===116)return __reads.length===1?function(){}:[];if(__index===122)return __reads.length===1?"A":"g";return __mode===0?__operand:__mode===1?1:0}
 function __store(n,value){__reads.push("destination");n.R[0]++;n.R[7]=value}
 function __raw(n){__reads.push("register");n.R[0]++;return __mode===0?__operand:__mode===1?1:0}
 var __vmThrow=false;var __helpers=[function(){},function(n,error){__vmThrow=true;throw error},function(){return {R:[0],U:undefined}},function(){},"__metadata",__raw];
 var __error=null;try{u[__index](__state,__tagged,__store,function(){return __scope},[globalThis,[Promise,{}],[],u],__helpers)}catch(error){__error=String(error)}
 report.reader_probes.push({opcode:__index,mode:__mode,reads:__reads,effects:__effects,error:__error,completed:__error===null||__vmThrow,vm_throw:__vmThrow});
}
console.log(JSON.stringify(report));})();`
	proxySource, _ := json.Marshal(string(b))
	probe = strings.Replace(probe, "SOURCE_PROXY", string(proxySource), 1)
	code := `globalThis.fetch=function(){return Promise.resolve({ok:true,status:200,text:function(){return Promise.resolve("")}})};var KPSDK={now:function(){return 0}};var window={Promise:Promise};` + strings.Replace(string(b), tail, probe, 1)
	path := filepath.Join(out, "original-unwrap.js")
	if err = os.WriteFile(path, []byte(code), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", path)
	result, err := cmd.Output()
	if err != nil {
		if e, ok := err.(*exec.ExitError); ok {
			return fmt.Errorf("original unwrap: %w: %s", err, e.Stderr)
		}
		return err
	}
	var data map[string]any
	if err = json.Unmarshal(result, &data); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "original-unwrap.json"), result, 0600); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{"source_sha256": digest(b), "script_sha256": digest([]byte(code)), "result_sha256": digest(result), "command": []string{"node", path}, "authority": "controlled original decoder and Proxy; application invocation omitted", "program_words": len(data["program"].([]any)), "decoded_handlers": len(data["handlers"].([]any)), "handler_errors": data["errors"]})
}
