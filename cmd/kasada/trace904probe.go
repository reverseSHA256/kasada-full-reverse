package main

// live904TraceProbe replaces the shipped entry invocation m(I) with a logging
// copy of the shipped dispatch loop. Every operation of the original loop is
// kept; only a step log, a step cap and re-entrancy bookkeeping are added. The
// logging loop is passed as helpers[3] in place of m, so nested closure
// invocations are traced as well — the Go kernel traces nested frames, so an
// unwrapped nested loop here would make the two step logs incomparable.
//
// Reads are attributed to the step whose handler is running, through a stack,
// and each step's log entry is pushed BEFORE its handler executes. Both match
// the Go kernel: it calls Observe at step start and fills the reads in place.
const live904TraceProbe = `var __log=[];var __count=0;var __logging=true;hostStepCount=function(){return __count};var __dummy=[],__limit=TRACE_LIMIT,__err=null,__mapBefore=null,__mapAfter=null;
var __readsStack=[],__depth=0;
function __wire(x){
 if(x===null)return null;
 var ty=typeof x;
 if(ty==="undefined")return "undefined";
 if(ty==="object"||ty==="function")return "object";
 if(ty==="boolean")return x;
 if(ty==="symbol")return "symbol";
 if(ty==="number"){
  if(x!==x){var b=new DataView(new ArrayBuffer(8));b.setFloat64(0,x);var h="";for(var q=0;q<8;q++){var z=b.getUint8(q).toString(16);h+=z.length<2?"0"+z:z}return "nan:"+h}
  if(x===Infinity)return "inf:true";if(x===-Infinity)return "inf:false";
  return x}
 if(ty==="string")return x.length>120?"str:"+x.length+":"+x.slice(0,60):x;
 return "other"}
function __push(kind,v){if(__logging&&__readsStack.length)__readsStack[__readsStack.length-1].push([kind,__wire(v)]);return v}
var __setter=u["\u0000kpset"];
if(typeof __setter!=="function"){throw new Error("delayed-key setter absent")}
__setter(DELAYED_KEY);
__mapBefore=Array.prototype.slice.call(u[Infinity]);
function __m(e){
 var n=[s,[M,W],t,u];
 var Xw=function(x){return __push("value",X(x))};
 var Bw=function(x,val){__push("destination",val);return B(x,val)};
 var rw=[j,D,h,__m,L,function(x){return __push("register",G(x))}];
 __depth++;
 try{
  while(true){
   // Past the retention limit the run CONTINUES and only stops being
   // recorded. Breaking here is what stopped the oracle from ever reaching
   // the async phase, and retaining every step is what killed it on memory.
   if(__logging&&__log.length>=__limit){__logging=false;if(__depth===1&&!__err)__err="trace-limit-logging-stopped"}
   __count++;
   var __pc=e.R[0];var __op=t[e.R[0]++];
   var i,__src=null;
   try{i=u[__op];__src=typeof i==="function"?String(i).slice(0,60):String(i)}
   catch(x){__log.push([__pc,__op,"LOOKUP:"+String(x),[],null]);if(__depth===1)__err="lookup";break}
   var __reads=[];
   var __entry=[__pc,__op,__src,__reads,null];
   if(__logging)__log.push(__entry);
   var N;
   __readsStack.push(__reads);
   try{N=i(e,Xw,Bw,f,n,rw)}
   catch(o){__entry[4]=String(o);__readsStack.pop();D(e,o);continue}
   __readsStack.pop();
   if(N===null){if(__depth===1)__err="halt";break}
  }
 }finally{__depth--}
}
try{__m(I)}catch(x){__err="driver:"+String(x)}
// The synchronous sweep only SCHEDULES the request: the SDK assembles and
// sends the /tl body from timer callbacks. driveTimers is the declared
// virtual-time loop the Go queue mirrors step for step, so the async
// continuation is traced here too and stays comparable. Timer callbacks
// re-enter the program through helpers[3] = __m, so their steps keep landing
// in the same log.
var __timersFired=0;var __emitted=false;
// The report is built in a function, not inline after the await, because the
// await is exactly what never returns.
//
// MEASURED: the four earlier oracle runs were read as "hung" and were not.
// They used ~37 s of CPU across 29 minutes of wall clock with RSS flat near
// 950 MB — the process was parked on the event loop with a live handle and no
// further progress, the same shape the Go run shows. So the ORIGINAL program,
// on the same declared input, also stalls; and because the only emit sat after
// the await of driveTimers, every one of those runs had already reached the
// answer and could not say it. The 10-minute Go deadline then killed node and
// wrote nothing (remaining.md §7c).
function __emitReport(reason){
 if(__emitted)return;__emitted=true;
 if(!__err)__err=reason;
 __mapAfter=Array.prototype.slice.call(u[Infinity]);
var __permuted=0;for(var __i=0;__i<__mapAfter.length;__i++)if(__mapAfter[__i]!==__i)__permuted++;
var __globalKeys=[];for(var __k in s)__globalKeys.push(__k);
var __globalOwnNames=Object.getOwnPropertyNames(s);
var __hostOwnNames={};
for (var __h of ["document","navigator","screen","location","performance","crypto","parent","history"]) {
 var __d=Object.getOwnPropertyDescriptor(s,__h);
 if (__d && "value" in __d && __d.value && typeof __d.value==="object") __hostOwnNames[__h]=Object.getOwnPropertyNames(__d.value);
}
// The retained log is emitted whole only while it stays small. A 2,000,000
// step budget can retain hundreds of megabytes, and JSON.stringify of that
// dies on heap before anything reaches Go — which would replace one silent
// failure with another. Past the threshold the TAIL is emitted, because the
// question §7b asks is about where the run ENDS, and steps always reports
// the true count so a windowed log is visible rather than mistaken for all.
 // A WINDOW of the log, when one is asked for.
 //
 // Needed for the async-phase differential (remaining.md §8): the original runs
 // 979,071 steps against our 576,028, and finding the FIRST diverging step means
 // reading the original's log from a chosen index — but the tail-only emit above
 // kept the last 20,000 entries, which are all pump, and discarded exactly the
 // region the comparison needs. LOG_FROM/LOG_TO are substituted by trace904.go
 // from LIVE904_LOG_WINDOW, mirroring LIVE904_WINDOW on the Go side.
 var __window="all",__out=__log,__from=LOG_FROM,__to=LOG_TO;
 if(__to>__from){__window="window:"+__from+"-"+__to;__out=__log.slice(__from,__to)}
 else if(__log.length>150000){__window="tail";__out=__log.slice(-20000)}
 var __json=JSON.stringify({steps:__log.length,error:__err,emit_reason:reason,log:__out,log_window:__window,
 global_enumerable_keys:__globalKeys,global_own_names:__globalOwnNames,host_own_names:__hostOwnNames,
 timers_fired:__timersFired,timers_pending:typeof hostTimers!=="undefined"?hostTimers.length:-1,
 host_events:typeof hostEvents!=="undefined"?hostEvents:null,
 mapping_length:__mapAfter.length,mapping_permuted:__permuted,
 mapping_changed:JSON.stringify(__mapBefore)!==JSON.stringify(__mapAfter)});
 // fs.writeSync(1, …) and NOT console.log, because the watchdog path exits
 // immediately afterwards: stdout to a pipe is asynchronous in Node, so a
 // large console.log followed by process.exit truncates the JSON and Go reports
 // a parse error instead of the result.
 //
 // The BUFFER form, (fd, buffer, offset, length), is required. The string form
 // is (fd, string, position[, encoding]) — the third argument is a FILE
 // POSITION, and Go reads this trace over a pipe, which cannot seek: the first
 // attempt died with "ESPIPE: invalid seek, write" after the watchdog had
 // correctly fired, so the run produced a diagnosis of the harness instead of
 // the report. The write is also guarded, because losing the report to a write
 // error is the one failure this whole function exists to prevent.
 var __wrote=false;
 try{
  if(typeof __realWriteSync==="function"&&typeof __realBuffer==="function"){
   var __buf=__realBuffer.from(__json,"utf8"),__at=0;
   while(__at<__buf.length){__at+=__realWriteSync(1,__buf,__at,__buf.length-__at)}
   __wrote=true;
  }
 }catch(x){__wrote=false}
 if(!__wrote)(typeof __emit==="function"?__emit:console.log)(__json);
 // Exit on EVERY path once the report is safely written, not only the
 // watchdog one. The completed run wrote its whole 36 MB and then LINGERED
 // on the same live handle the program leaves behind, so the 10-minute
 // deadline killed it and Go reported a failure for a run whose output was
 // already complete on disk.
 if(typeof __realExit==="function"&&__wrote)__realExit(0);
}
// The idle watchdog. Real timers are captured before the fixtures replace the
// globals (live904RealTimersJS), so this ticks in wall-clock time while the
// program's own virtual queue is stalled. __count moves on every dispatched
// step, so "unchanged across two ticks" means the dispatch loop has stopped.
var __lastCount=-1,__idleTicks=0;
if(typeof __realSetInterval==="function"){
 var __wd=__realSetInterval(function(){
  if(__count!==__lastCount){__lastCount=__count;__idleTicks=0;return}
  if(++__idleTicks<5)return;
  if(typeof __realClearInterval==="function")__realClearInterval(__wd);
  __emitReport("watchdog-idle");
 },1000);
 // Unreferenced so the watchdog itself can never be the handle that keeps a
 // finished run alive.
 if(__wd&&typeof __wd.unref==="function")__wd.unref();
}
(async function(){
 if(typeof driveTimers==="function"){
  try{__timersFired=await driveTimers(TIMER_LIMIT)}
  catch(x){if(!__err)__err="timers:"+String(x)}
 }
 __emitReport("complete");})();})();`

// live904NativeToStringJS makes the oracle's declared host functions report
// native source, as a browser does. The 904 program calls
// Function.prototype.toString.call(navigator.plugins.refresh) and compares, so a
// fixture that leaks its own JavaScript source is not browser-faithful and the
// Go realm — which reports "[native code]" — would differ for the wrong reason.
//
// The SDK's own functions keep their real source, exactly as in a browser. A
// function is treated as a declared fixture function when its source carries one
// of the fixture's own markers; SDK handler and closure sources never do.
const live904NativeToStringJS = `(function(){
function patchRealm(scope){
var real=scope.Function.prototype.toString;
// A function is SDK code when it is a decoded handler, a new Function(...)
// result, or a VM closure trampoline. Everything else the program can reach —
// engine builtins, Node.s own JavaScript builtins and declared fixture
// functions — is native in a browser, so it reports native here.
var sdkSource=/^function\s*\(n,e,a,v,i,o\)\s*\{|^function anonymous\s*\(|^function\s*\(\)\s*\{var f=/;
// A Proxy over the NATIVE toString, not a plain function. Two requirements have
// to hold at once: the apply trap supplies browser-faithful "[native code]" text
// for declared host functions, and the replacement must still look and behave
// native to V8 itself, because the program runs
// new Function("class kekko extends Function.toString {}")
// and compares the resulting TypeError message. A Proxy over a non-constructor
// is not constructible, and V8 renders it as "function toString() { [native
// code] }" in that message, exactly as a browser does.
var patched=new Proxy(real,{apply:function(target,thisArg,args){
 var source=Reflect.apply(target,thisArg,args);
 if(sdkSource.test(source))return source;
 // Engine builtins and bound functions already report native text; V8 names
 // a bound function "bound f" but still renders it as "function () {
 // [native code] }", so re-synthesising from the name would be wrong.
 if(/\{\s*\[native code\]\s*\}\s*$/.test(source))return source;
 return "function "+(thisArg&&thisArg.name?thisArg.name:"")+"() { [native code] }";
}});
scope.Object.defineProperty(scope.Function.prototype,"toString",{value:patched,writable:true,configurable:true});
}
// Both realms: the second realm has its own Function.prototype.toString, and
// the program reaches host functions through it as well.
patchRealm(globalThis);
if(typeof cleanWindow!=="undefined"&&cleanWindow&&cleanWindow!==globalThis)patchRealm(cleanWindow);
})();`

// live904NameHostFunctionsJS gives declared host functions the names a browser
// gives them. The fixtures define many of them as an object-literal "value"
// property, and JavaScript then infers the name "value"; a browser reports the
// API name. The 904 program reads Function.prototype.toString of host functions
// and the name appears in that text, so the inferred name is a divergence.
//
// Only own DATA properties are inspected, so no getter is invoked and no host
// event is recorded by this pass.
const live904NameHostFunctionsJS = `(function(){
var roots=[["globalThis",globalThis]];
for (var name of ["document","navigator","screen","location","performance","crypto","parent","history"]) {
  var d=Object.getOwnPropertyDescriptor(globalThis,name);
  if (d && "value" in d && d.value && typeof d.value === "object") roots.push([name,d.value]);
}
for (var pair of roots) {
  var object=pair[1];
  for (var key of Object.getOwnPropertyNames(object)) {
    var pd;
    try { pd=Object.getOwnPropertyDescriptor(object,key) } catch (e) { continue }
    if (!pd || !("value" in pd) || typeof pd.value !== "function") continue;
    var current=pd.value.name;
    if (current === key) continue;
    if (current !== "" && current !== "value") continue;
    try { Object.defineProperty(pd.value,"name",{value:key,writable:false,enumerable:false,configurable:true}) } catch (e) {}
  }
}
})();`
