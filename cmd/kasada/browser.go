package main

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// Instrument only the dispatch boundary. All original handler bodies, operand
// readers, bootstrap, exception helpers and Proxy remain intact. The metadata
// comes from Go's source-validated decoder, never from evaluating operands twice.
func instrument(source string, image *vm.Image) (string, error) {
	ins, err := image.Disassemble(0, image.CodeEnd)
	if err != nil {
		return "", err
	}
	type spec struct {
		Op     int    `json:"op"`
		Dest   *int64 `json:"dest,omitempty"`
		Target *int64 `json:"target,omitempty"`
		Args   *int64 `json:"args,omitempty"`
		Entry  *int   `json:"entry,omitempty"`
		Key    string `json:"key,omitempty"`
	}
	specs := map[int]spec{}
	for _, in := range ins {
		s := spec{Op: in.Opcode, Dest: in.Dest}
		if in.Opcode == 59 {
			if n, ok := in.Operands[0].Value.(int64); ok {
				entry := int(n)
				s.Entry = &entry
			}
		}
		target := -1
		switch in.Opcode {
		case 6, 29, 66, 69, 51:
			target = 0
		case 55:
			target = 1
		}
		if target >= 0 && in.Operands[target].Kind == "register" {
			n := in.Operands[target].Value.(int64)
			s.Target = &n
		}
		if in.Opcode == 55 && in.Operands[2].Kind == "register" {
			n := in.Operands[2].Value.(int64)
			s.Args = &n
		}
		if in.Opcode == 0 || in.Opcode == 39 {
			j := 0
			if in.Opcode == 0 {
				j = 1
			}
			if k, ok := in.Operands[j].Value.(string); ok {
				s.Key = k
			}
		}
		specs[in.PC] = s
	}
	b, err := json.Marshal(specs)
	if err != nil {
		return "", err
	}
	const anchor = "U(I)})();"
	if strings.Count(source, anchor) != 1 {
		return "", fmt.Errorf("unique bootstrap invocation not found")
	}
	code := `
var __vr=window.__vmResearch,__spec=SPEC,__ids=new WeakMap(),__scopes=new WeakMap(),__closures=new WeakMap(),__origins=new WeakMap(),__next=0,__scopeNext=0,__cache={},__active=[],__byEntry=new Map(),__entryScopes=new Map();
window.__vmResearchInvoke=function(entry,args,receiver){if(!__byEntry.has(entry))throw new Error("closure not created: "+entry);return Reflect.apply(__byEntry.get(entry),receiver,args)};
window.__vmResearchReadSlot=function(entry,slot){return __entryScopes.get(entry).s[slot]};
function __id(v){if((typeof v!=="object"||v===null)&&typeof v!=="function")return null;var id=__ids.get(v);if(!id){id=++__next;__ids.set(v,id)}return id}
function __sid(v){if(!v)return null;var id=__scopes.get(v);if(!id){id=++__scopeNext;__scopes.set(v,id)}return id}
var __base=u;
u=new Proxy(__base,{get:function(target,key,receiver){
 var fn=Reflect.get(target,key,receiver),op=Number(key);
 if(typeof fn!=="function"||!Number.isInteger(op))return fn;
 if(__cache[key])return __cache[key];
 return __cache[key]=function(n){
  var regs=n.o,pc=regs[0]-1,sp=__spec[pc],scope=regs[1],frame=__id(regs),sid=__sid(scope);
  if(++__vr.steps>3000000){__vr.truncated=true;return null}
  __vr.pcs[pc]=(__vr.pcs[pc]||0)+1;
  var entry=scope?__closures.get(scope.a):undefined,from=__active.length?__active[__active.length-1]:null;
  if(!__vr.frames[frame])__vr.frames[frame]={frame:frame,scope:sid,parent_scope:__sid(scope&&scope.m),entry:entry===undefined?null:entry,first_pc:pc,entered_during_pc:from};
  if(sp&&sp.entry!==undefined&&pc===sp.entry)__vr.entries[pc]=(__vr.entries[pc]||0)+1;
  if(entry!==undefined&&pc===entry)__vr.entries[entry]=(__vr.entries[entry]||0)+1;
  if(entry!==undefined&&pc===entry)__entryScopes.set(entry,scope);
  var call=null;
  if(sp&&sp.target!==undefined){var callee=regs[sp.target];call={pc:pc,op:op,frame:frame,scope:sid,target_id:__id(callee),target_entry:__closures.has(callee)?__closures.get(callee):null,origin:__origins.get(callee)||null};if(__vr.captureSyntheticValues&&sp.args!==undefined&&call.origin==="sha256")call.synthetic_input=regs[sp.args][0];__vr.calls.push(call)}
  __active.push(pc);
  try{
   var result=Reflect.apply(fn,this,arguments);
   if(sp&&sp.dest!==undefined){var value=regs[sp.dest];
    if(op===59&&typeof value==="function"){__closures.set(value,sp.entry);__byEntry.set(sp.entry,value);__vr.created.push({pc:pc,entry:sp.entry,id:__id(value),scope:sid})}
    if(sp.key&&typeof value==="function")__origins.set(value,sp.key);
   }
   if(call){call.next_pc=n.o[0];if(call.synthetic_input!==undefined&&typeof n.o[2]==="string")call.synthetic_output=n.o[2]}
   return result;
  }catch(error){__vr.exceptions.push({pc:pc,op:op,type:typeof error});throw error}
  finally{__active.pop()}
 };
}});
`
	code = strings.Replace(code, "SPEC", string(b), 1)
	return strings.Replace(source, anchor, code+anchor, 1), nil
}

const browserPrelude = `
window.__vmResearch={steps:0,pcs:{},frames:{},entries:{},calls:[],created:[],exceptions:[],errors:[],network:[],truncated:false};
window.addEventListener("error",function(e){__vmResearch.errors.push({type:"error",message:e.message,line:e.lineno,column:e.colno})});
window.addEventListener("unhandledrejection",function(e){__vmResearch.errors.push({type:"unhandledrejection",value_type:typeof e.reason})});
// The fixed browser profile has no user's cookies or credentials. Record only
// endpoint basenames; CSP denies external connections and child frames.
new PerformanceObserver(function(list){list.getEntries().forEach(function(e){var u=new URL(e.name);__vmResearch.network.push({host:u.hostname,endpoint:u.pathname.split("/").pop(),start_ms:e.startTime,duration_ms:e.duration,bytes:e.transferSize})})}).observe({type:"resource",buffered:true});
`

func browserRun(input, out, scenario string) error {
	src, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	image, err := vm.Load(filepath.Dir(input))
	if err != nil {
		return err
	}
	derived, err := instrument(string(src), image)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "p.instrumented.js"), []byte(derived), 0600); err != nil {
		return err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	var mu sync.Mutex
	requests := []map[string]any{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, map[string]any{"utc": time.Now().UTC().Format(time.RFC3339Nano), "method": r.Method, "endpoint": filepath.Base(r.URL.Path)})
		mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; connect-src 'self'; frame-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'")
		if strings.HasSuffix(r.URL.Path, "/p.js") {
			w.Header().Set("Content-Type", "application/javascript")
			if r.URL.Query().Get("instrumented") == "1" {
				_, _ = w.Write([]byte(derived))
			} else {
				_, _ = w.Write(src)
			}
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		action := ""
		switch scenario {
		case "primitives":
			action = primitiveScenario
		case "configure":
			action = configureScenario
		case "boot":
		default:
			http.Error(w, "unknown scenario", 400)
			return
		}
		fmt.Fprintf(w, `<!doctype html><title>Isolated VM reference</title><pre id="report"></pre><script>%s</script><script src="/00000000-0000-0000-0000-000000000000/00000000-0000-0000-0000-000000000000/p.js?instrumented=%s"></script><script>%s;setTimeout(function(){var d=Object.getOwnPropertyDescriptor(window,"KPSDK");__vmResearch.kpsdk_descriptor=d?{getter:!!d.get,setter:!!d.set,type:typeof d.value,keys:d.value?Object.keys(d.value):[]}:null;__vmResearch.user_agent=navigator.userAgent;document.getElementById("report").textContent=JSON.stringify(__vmResearch)},1500)</script>`, browserPrelude, r.URL.Query().Get("instrumented"), action)
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	chrome := "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	runs := []toolRun{}
	for _, variant := range []string{"baseline", "instrumented"} {
		profile, err := os.MkdirTemp(out, "chrome-"+variant+"-")
		if err != nil {
			return err
		}
		profile, _ = filepath.Abs(profile)
		q := "0"
		if variant == "instrumented" {
			q = "1"
		}
		log := filepath.Join(out, variant+".chrome.log")
		r := execute(ctx, log, chrome, "--headless=new", "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-sync", "--disable-extensions", "--disable-quic", "--user-data-dir="+profile, "--virtual-time-budget=3000", "--dump-dom", "http://"+listener.Addr().String()+"/?instrumented="+q)
		r.InputSHA256 = digest(src)
		runs = append(runs, r)
		if r.Error != "" {
			return fmt.Errorf("browser %s: %s", variant, r.Error)
		}
		b, err := os.ReadFile(log)
		if err != nil {
			return err
		}
		m := regexp.MustCompile(`(?s)<pre id="report">(.*?)</pre>`).FindSubmatch(b)
		if len(m) != 2 {
			return fmt.Errorf("browser %s produced no report", variant)
		}
		var report any
		if err = json.Unmarshal([]byte(html.UnescapeString(string(m[1]))), &report); err != nil {
			return fmt.Errorf("browser %s report: %w", variant, err)
		}
		if err = writeJSON(filepath.Join(out, variant+".json"), report); err != nil {
			return err
		}
		// Disposable profile contains no evidence needed for analysis.
		_ = os.RemoveAll(profile)
	}
	mu.Lock()
	err = writeJSON(filepath.Join(out, "server-requests.json"), requests)
	mu.Unlock()
	if err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "tool-runs.json"), runs)
}
