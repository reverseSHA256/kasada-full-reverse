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

// The 904 dispatch loop is
//
//	function m(e){var n=[s,[M,W],t,u];var r=[j,D,h,m,L,G];
//	  while(true){var i=u[t[e.R[0]++]];try{var N=i(e,X,B,f,n,r);if(N===null)break}catch(o){D(e,o)}}}
//
// so a handler is called as (frame, taggedRead, store, scopeOf, realm, helpers)
// with helpers[5] the raw register reader — the same convention as the 522 live
// build. The probe below replaces the entry invocation `m(I)` so the decoder,
// the handler Proxy and the operand readers run as shipped while the
// application never starts.
const live904UnwrapProbe = `var report={program:t,table:P,handlers:[],errors:[]};
report.permutation=u[Infinity];
report.delayed_key=DELAYED_KEY;
var __setter=u["\u0000kpset"];
if(typeof __setter!=="function"){throw new Error("delayed-key setter absent")}
__setter(DELAYED_KEY);
report.handler_count=HANDLER_COUNT;
for(var index=0;index<HANDLER_COUNT;index++){try{var fn=u[index];report.handlers.push({opcode:index,source:Function.prototype.toString.call(fn)})}catch(error){report.errors.push({opcode:index,error:String(error)})}}
report.tag_probes=[];
for(var __tag of g){try{var __ptr=[0],__value=U([__tag,1,65,0,0],__ptr,g);report.tag_probes.push({tag:__tag,type:typeof __value,value:String(__value),consumed:__ptr[0]})}catch(error){report.tag_probes.push({tag:__tag,error:String(error)})}}
report.reader_probes=[];
for(var __index=0;__index<HANDLER_COUNT;__index++)for(var __mode=0;__mode<3;__mode++){
 var __reads=[],__effects=[],__registers=[0],__state={R:__registers,U:undefined,s:new Map()},__operand;
 __operand=new Proxy(function(){return 1},{get:function(t,key){if(key===Symbol.toPrimitive)return function(){return 1};if(key==="length")return 1;if(key==="__metadata")return undefined;if(key===Symbol.iterator)return undefined;if(key==="1")__effects.push({kind:"property_get",read_count:__reads.length});return Reflect.get(t,key)},set:function(t,key,value,receiver){if(key==="1")__effects.push({kind:"property_set",read_count:__reads.length});return Reflect.set(t,key,value,receiver)},has:function(){return true}});
 var __slots=new Proxy({},{has:function(){return true},get:function(){return __operand},set:function(){return true}});
 var __scope={v:__slots,T:__operand,_:__operand,O:undefined,R:[0],S:undefined,y:undefined,g:undefined,j:undefined,p:undefined};__registers[1]=__scope;__registers[2]=__operand;__registers[3]=[];
 function __tagged(n){__reads.push("value");n.R[0]++;if(__index===91)return __reads.length===1?function(){}:[];if(__index===114)return __reads.length===1?"A":"g";return __mode===0?__operand:__mode===1?1:0}
 function __store(n,value){__reads.push("destination");n.R[0]++;n.R[7]=value}
 function __raw(n){__reads.push("register");n.R[0]++;return __mode===0?__operand:__mode===1?1:0}
 var __vmThrow=false;var __helpers=[function(){},function(n,error){__vmThrow=true;throw error},function(){return {R:[0],U:undefined}},function(){},"__metadata",__raw];
 var __error=null;try{u[__index](__state,__tagged,__store,function(){return __scope},[globalThis,[Promise,{}],[],u],__helpers)}catch(error){__error=String(error)}
 report.reader_probes.push({opcode:__index,mode:__mode,reads:__reads,effects:__effects,error:__error,completed:__error===null||__vmThrow,vm_throw:__vmThrow});
}
console.log(JSON.stringify(report));})();`

// unwrapLive904 runs the ORIGINAL 904 decoder, handler Proxy and operand
// readers under Node without calling the application entrypoint, and records
// the per-handler operand read order that the Go read profile needs.
func unwrapLive904(input, out, at string, delayedKey uint16) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	text := string(b)
	const tail = "m(I)})();"
	if strings.Count(text, tail) != 1 {
		return fmt.Errorf("unsupported 904 wrapper: unique entry invocation absent")
	}
	if !strings.Contains(text, "var g=[38,40,20,44,6,22]") {
		return fmt.Errorf("source is not the observed 904 profile")
	}
	atMS := time.Now().UnixMilli()
	if at != "" {
		when, err := time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return err
		}
		atMS = when.UnixMilli()
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	probe := strings.NewReplacer(
		"DELAYED_KEY", fmt.Sprint(delayedKey),
		"HANDLER_COUNT", "186",
	).Replace(live904UnwrapProbe)
	// The decoder buckets Date.now(); pin it to the capture clock so the
	// shipped 19-word checksum accepts the bucket.
	clock := fmt.Sprintf(`Date=(function(R){function D(){if(arguments.length)return new R(arguments[0]);return new R(%d)}`+
		`D.now=function(){return %d};D.prototype=R.prototype;D.parse=R.parse;D.UTC=R.UTC;return D})(Date);`, atMS, atMS)
	head := `globalThis.fetch=function(){return Promise.resolve({ok:true,status:200,text:function(){return Promise.resolve("")}})};` +
		`var KPSDK={now:function(){return 0}};var window={Promise:Promise};`
	code := clock + head + strings.Replace(text, tail, probe, 1)
	path := filepath.Join(out, "original-unwrap-904.js")
	if err = os.WriteFile(path, []byte(code), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "--stack-size=8000", path)
	result, err := cmd.Output()
	if err != nil {
		if e, ok := err.(*exec.ExitError); ok {
			return fmt.Errorf("original 904 unwrap: %w: %s", err, e.Stderr)
		}
		return err
	}
	var data struct {
		Program      []int64 `json:"program"`
		HandlerCount int     `json:"handler_count"`
		Handlers     []struct {
			Opcode int    `json:"opcode"`
			Source string `json:"source"`
		} `json:"handlers"`
		Errors       []map[string]any `json:"errors"`
		TagProbes    []map[string]any `json:"tag_probes"`
		Permutation  []int            `json:"permutation"`
		ReaderProbes []struct {
			Opcode    int      `json:"opcode"`
			Mode      int      `json:"mode"`
			Reads     []string `json:"reads"`
			Error     string   `json:"error"`
			Completed bool     `json:"completed"`
		} `json:"reader_probes"`
	}
	if err = json.Unmarshal(result, &data); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "original-unwrap-904.json"), result, 0600); err != nil {
		return err
	}
	complete := map[int]bool{}
	incomplete := map[int]string{}
	for _, p := range data.ReaderProbes {
		if p.Completed {
			complete[p.Opcode] = true
		} else if _, ok := incomplete[p.Opcode]; !ok {
			incomplete[p.Opcode] = p.Error
		}
	}
	missing := []int{}
	for op := 0; op < data.HandlerCount; op++ {
		if !complete[op] {
			missing = append(missing, op)
		}
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"source_sha256": digest(b), "script_sha256": digest([]byte(code)), "result_sha256": digest(result),
		"command": []string{"node", "--stack-size=8000", path}, "at_ms": atMS, "delayed_key": delayedKey,
		"authority":        "controlled original 904 decoder, Proxy and operand readers; application invocation omitted",
		"program_words":    len(data.Program),
		"decoded_handlers": len(data.Handlers), "handler_errors": data.Errors,
		"permutation_len": len(data.Permutation), "tag_probes": data.TagProbes,
		"reader_probes": len(data.ReaderProbes), "handlers_without_complete_reads": missing,
		"first_error_per_incomplete_handler": incomplete,
	})
}

// Two 904 handlers reach a native constructor whose arguments cannot be the
// generic probe operand: opcode 91 is `new (Function.bind.apply(v, i))`, which
// needs a callable and an array, and opcode 114 is `new RegExp(src, flags)`,
// which needs a valid pattern and flag string. The 522 live build needed the
// identical two shapes at its opcodes 116 and 122, which is independent
// evidence that the two slots are the same operations across builds.
