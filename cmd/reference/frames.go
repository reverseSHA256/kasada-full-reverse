package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// Frame experiments run small Go-assembled programs through the ORIGINAL
// dispatcher U and helpers X (return), D (throw), h (new frame) and j, so VM
// calls, closures, scopes and try/finally can be observed instead of assumed.

type asm struct {
	words  []int64
	labels map[string]int
	fixups map[int]string
}

func newAsm() *asm { return &asm{labels: map[string]int{}, fixups: map[int]string{}} }

// Word encodings: lit is a tagged integer, reg is a register (value or raw
// read), dst is a destination word, ref is a tagged integer label address.
type word interface{}
type lit int64
type reg int64
type ref string
type raw int64

// str is a tagged string operand: tag 30, length, offset into frameTable.
type str struct{ n, off int64 }

// dbl is a tagged IEEE 754 double: tag 4, high word, low word.
type dbl float64

const (
	tagNull      = raw(40)
	tagUndefined = raw(26)
)

func (a *asm) label(name string) *asm { a.labels[name] = len(a.words); return a }
func (a *asm) op(code int, args ...word) *asm {
	a.words = append(a.words, int64(code))
	for _, w := range args {
		switch v := w.(type) {
		case lit:
			a.words = append(a.words, int64(v)*2+1)
		case reg:
			a.words = append(a.words, int64(v)<<5)
		case raw:
			a.words = append(a.words, int64(v))
		case str:
			a.words = append(a.words, 30, v.n, v.off)
		case dbl:
			bits := math.Float64bits(float64(v))
			a.words = append(a.words, 4, int64(bits>>32), int64(uint32(bits)))
		case ref:
			a.fixups[len(a.words)] = string(v)
			a.words = append(a.words, 0)
		}
	}
	return a
}
func (a *asm) build() ([]int64, error) {
	for at, name := range a.fixups {
		target, ok := a.labels[name]
		if !ok {
			return nil, fmt.Errorf("undefined label %q", name)
		}
		a.words[at] = int64(target)*2 + 1
	}
	return a.words, nil
}

type frameCase struct {
	Name   string         `json:"name"`
	Words  []int64        `json:"words"`
	Labels map[string]int `json:"labels"`
	Expect map[string]any `json:"expect"`
	Note   string         `json:"note"`
	// Init presets registers of the main frame: a number, a string, or
	// {"global": "Math.max"} resolved against the runtime's global object.
	Init map[string]any `json:"init,omitempty"`
	// After is observed after bounded Promise checkpoints. Cases are run
	// serially so callbacks retain their own t/trace/frame environment.
	After         map[string]any            `json:"after,omitempty"`
	Checkpoints   int                       `json:"checkpoints,omitempty"`
	RuntimeExpect map[string]map[string]any `json:"runtimeExpect,omitempty"`
	// Opcode and TaggedLiteral describe generated handler cases. GojaUnsafe
	// marks inputs where goja is known to deviate from ECMAScript (1b).
	Opcode        int  `json:"opcode,omitempty"`
	TaggedLiteral bool `json:"-"`
	GojaUnsafe    bool `json:"gojaUnsafe,omitempty"`
}

const (
	opPropSet, opCatch, opFinally, opScopeChainSet, opNewObj   = 37, 4, 1, 28, 20
	opEndFinally, opStoreExc, opEmptyArray, opIdentity, opCall = 18, 42, 49, 52, 55
	opScopeGet, opClosure, opReturn, opReturnUndef, opCall0    = 56, 59, 65, 67, 69
	opGetExc, opHalt, opClearExc, opThis, opThrow, opScopeDecl = 70, 72, 80, 81, 85, 19
	opRestoreTry, opSaveTry, opConstruct, opStoreCallee        = 14, 34, 51, 5
)

func frameCases() ([]frameCase, error) {
	type spec struct {
		name, note string
		expect     map[string]any
		body       func(a *asm)
	}
	closure := func(a *asm) { a.op(opClosure, ref("f"), lit(0), lit(0), reg(8)) }
	vmCall := func(a *asm) { a.op(opEmptyArray, reg(9)).op(opCall, tagUndefined, reg(8), reg(9)) }
	catchAt := func(a *asm) { a.label("c").op(opGetExc, reg(10)).op(opClearExc).op(opHalt) }
	specs := []spec{
		{"vm_call_return", "op55 on a VM closure switches frames; X restores caller registers and writes R2",
			map[string]any{"R10": 7, "maxDepth": 2}, func(a *asm) {
				closure(a)
				vmCall(a)
				a.op(opIdentity, reg(2), reg(10)).op(opHalt)
				a.label("f").op(opReturn, lit(7))
			}},
		{"vm_call_this_and_args", "callee sees receiver as frame.h and arguments in R4.. ; R3 is the arguments object",
			map[string]any{"R10": 5, "R11.got": 5, "R11.argc": 1}, func(a *asm) {
				closure(a)
				a.op(opNewObj, reg(11)).op(opEmptyArray, reg(9)).op(opPropSet, reg(9), lit(0), lit(5))
				a.op(opCall, reg(11), reg(8), reg(9)).op(opIdentity, reg(2), reg(10)).op(opHalt)
				a.label("f").op(opThis, reg(12)).op(opPropSet, reg(12), raw(30), raw(3), raw(0), reg(4))
				a.op(0, reg(3), raw(30), raw(6), raw(7), reg(13))
				a.op(opPropSet, reg(12), raw(30), raw(4), raw(3), reg(13)).op(opReturn, reg(4))
			}},
		{"native_invokes_closure", "a native call of a VM closure runs a nested U from a fresh h() frame; word 0 HALT is the return trampoline",
			map[string]any{"R10": 7, "maxDepth": 1}, func(a *asm) {
				closure(a)
				a.op(opCall0, reg(8), reg(10)).op(opHalt)
				a.label("f").op(opReturn, lit(7))
			}},
		{"catch_same_frame", "D jumps to frame.i and stores {Z:value} in n.n; op70 reads it, op80 clears it",
			map[string]any{"R10": 9, "pending": false}, func(a *asm) {
				a.op(opCatch, ref("c")).op(opThrow, lit(9)).op(opHalt)
				catchAt(a)
			}},
		{"catch_across_frames", "D pops callee frames (e.o = scope.o) until a frame with a catch address",
			map[string]any{"R10": 9, "finalDepth": 1}, func(a *asm) {
				closure(a)
				a.op(opCatch, ref("c"))
				vmCall(a)
				a.op(opHalt)
				catchAt(a)
				a.label("f").op(opThrow, lit(9))
			}},
		{"return_through_finally", "X with frame.l set jumps to finally and parks the value in frame.T; op18 resumes the return",
			map[string]any{"R10": 7, "visited": "fin"}, func(a *asm) {
				closure(a)
				vmCall(a)
				a.op(opIdentity, reg(2), reg(10)).op(opHalt)
				a.label("f").op(opFinally, ref("fin")).op(opReturn, lit(7))
				a.label("fin").op(opFinally, tagNull).op(opEndFinally, lit(0)).op(opHalt)
			}},
		{"throw_skips_finally_without_catch", "D consults only frame.i, never frame.l: a finally address alone does not intercept a throw",
			map[string]any{"R10": 9, "notVisited": "fin"}, func(a *asm) {
				closure(a)
				a.op(opCatch, ref("c"))
				vmCall(a)
				a.op(opHalt)
				catchAt(a)
				a.label("f").op(opFinally, ref("fin")).op(opThrow, lit(9))
				a.label("fin").op(opHalt)
			}},
		{"rethrow_after_finally", "op42 parks the exception in a scope slot; op18 rethrows it through D after the catch address is cleared",
			map[string]any{"R10": 9, "visited": "fc"}, func(a *asm) {
				closure(a)
				a.op(opCatch, ref("c"))
				vmCall(a)
				a.op(opHalt)
				catchAt(a)
				a.label("f").op(opCatch, ref("fc")).op(opThrow, lit(9))
				a.label("fc").op(opCatch, tagNull).op(opStoreExc, lit(2)).op(opEndFinally, lit(2)).op(opHalt)
			}},
		{"closure_reads_parent_scope", "closure scope m is the defining frame scope; op56 walks m links",
			map[string]any{"R10": 42}, func(a *asm) {
				a.op(opScopeDecl, lit(1), lit(42))
				closure(a)
				a.op(opCall0, reg(8), reg(10)).op(opHalt)
				a.label("f").op(opScopeGet, lit(1), reg(12)).op(opReturn, reg(12))
			}},
		{"closure_writes_parent_scope", "op28 updates the nearest existing slot in the chain (aliasing between closure and definer)",
			map[string]any{"R10": 5}, func(a *asm) {
				a.op(opScopeDecl, lit(1), lit(42))
				closure(a)
				a.op(opCall0, reg(8), reg(11)).op(opScopeGet, lit(1), reg(10)).op(opHalt)
				a.label("f").op(opScopeChainSet, lit(1), lit(5)).op(opReturnUndef)
			}},
		{"missing_scope_slot_throws_ball", "op56 on an undeclared slot throws the string 'ball', catchable by VM code",
			map[string]any{"R10": "ball"}, func(a *asm) {
				closure(a)
				a.op(opCatch, ref("c"))
				vmCall(a)
				a.op(opHalt)
				catchAt(a)
				a.label("f").op(opScopeGet, lit(3), reg(12)).op(opReturn, reg(12))
			}},
		{"save_restore_try_state", "op34 parks frame.T in a slot and clears it (op18 then has nothing to resume); op14 puts it back and op18 resumes the original return",
			map[string]any{"R10": 7, "visited": "mid", "notVisited": "after"}, func(a *asm) {
				closure(a)
				vmCall(a)
				a.op(opIdentity, reg(2), reg(10)).op(opHalt)
				a.label("f").op(opFinally, ref("fin")).op(opReturn, lit(7))
				a.label("fin").op(opFinally, tagNull).op(opSaveTry, lit(5)).op(opEndFinally, lit(6))
				a.label("mid").op(opRestoreTry, lit(5)).op(opEndFinally, lit(6))
				a.label("after").op(opHalt)
			}},
		{"nested_return_beats_saved_try_state", "a return inside the finally body sets frame.T, so op14 does not overwrite it with the saved outer return",
			map[string]any{"R10": 8, "visited": "fin2"}, func(a *asm) {
				closure(a)
				vmCall(a)
				a.op(opIdentity, reg(2), reg(10)).op(opHalt)
				a.label("f").op(opFinally, ref("fin")).op(opReturn, lit(7))
				a.label("fin").op(opSaveTry, lit(5)).op(opFinally, ref("fin2")).op(opReturn, lit(8))
				a.label("fin2").op(opRestoreTry, lit(5)).op(opFinally, tagNull).op(opEndFinally, lit(6)).op(opHalt)
			}},
		{"pending_exception_blocks_try_restore", "op14 skips restoration while an exception is pending; the saved return is lost even after op80 clears it",
			map[string]any{"R10": 3}, func(a *asm) {
				closure(a)
				vmCall(a)
				a.op(opIdentity, reg(2), reg(10)).op(opHalt)
				a.label("f").op(opFinally, ref("fin")).op(opReturn, lit(7))
				a.label("fin").op(opFinally, tagNull).op(opSaveTry, lit(5)).op(opCatch, ref("ca")).op(opThrow, lit(9))
				a.label("ca").op(opRestoreTry, lit(5)).op(opClearExc).op(opEndFinally, lit(6)).op(opReturn, lit(3))
			}},
		{"try_restore_after_exception_cleared", "control for the previous case: with the exception cleared first, op14 restores and op18 resumes the saved return",
			map[string]any{"R10": 7}, func(a *asm) {
				closure(a)
				vmCall(a)
				a.op(opIdentity, reg(2), reg(10)).op(opHalt)
				a.label("f").op(opFinally, ref("fin")).op(opReturn, lit(7))
				a.label("fin").op(opFinally, tagNull).op(opSaveTry, lit(5)).op(opCatch, ref("ca")).op(opThrow, lit(9))
				a.label("ca").op(opClearExc).op(opRestoreTry, lit(5)).op(opEndFinally, lit(6)).op(opReturn, lit(3))
			}},
		{"construct_vm_closure", "op51 is new(fn)(...args) on a copy of the argument array; a VM closure sees the new object as frame.h and an undefined return yields it",
			map[string]any{"R10.got": 5, "R9.length": 1, "maxDepth": 1}, func(a *asm) {
				closure(a)
				a.op(opEmptyArray, reg(9)).op(opPropSet, reg(9), lit(0), lit(5))
				a.op(opConstruct, reg(8), reg(9), reg(10)).op(opHalt)
				a.label("f").op(opThis, reg(12)).op(opPropSet, reg(12), str{3, 0}, reg(4)).op(opReturnUndef)
			}},
		{"construct_returns_object", "a VM constructor that returns an object replaces the allocated receiver (ordinary JS new semantics through the closure wrapper)",
			map[string]any{"R10.got": 6, "R10.arg": map[string]any{"undef": true}}, func(a *asm) {
				closure(a)
				a.op(opEmptyArray, reg(9)).op(opConstruct, reg(8), reg(9), reg(10)).op(opHalt)
				a.label("f").op(opThis, reg(12)).op(opPropSet, reg(12), str{3, 3}, lit(1))
				a.op(opNewObj, reg(13)).op(opPropSet, reg(13), str{3, 0}, lit(6)).op(opReturn, reg(13))
			}},
		{"closure_metadata", "op59 stores {Y: entry, m: defining scope, K: self, k} under key r[4]; k stays undefined because n.U is never set; name/length come from operands 2/3",
			map[string]any{"meta:R8.Y": map[string]any{"label": "f"}, "meta:R8.k": map[string]any{"undef": true}, "same:meta:R8.K,R8": true,
				"R8.length": 2, "R8.name": "got"}, func(a *asm) {
				a.op(opClosure, ref("f"), str{3, 0}, lit(2), reg(8)).op(opHalt)
				a.label("f").op(opReturnUndef)
			}},
		{"scope_store_callee", "op5 stores the running closure (scope.a) in a slot, giving named function expressions self-reference",
			map[string]any{"same:R10,R8": true}, func(a *asm) {
				closure(a)
				vmCall(a)
				a.op(opIdentity, reg(2), reg(10)).op(opHalt)
				a.label("f").op(opStoreCallee, lit(4)).op(opScopeGet, lit(4), reg(12)).op(opReturn, reg(12))
			}},
	}
	out := make([]frameCase, 0, len(specs))
	for _, s := range specs {
		a := newAsm()
		a.op(opHalt).label("main")
		s.body(a)
		words, err := a.build()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.name, err)
		}
		out = append(out, frameCase{Name: s.name, Words: words, Labels: a.labels, Expect: s.expect, Note: s.note})
	}
	return out, nil
}

// frameTable (handlercases.go) is the experiment string table; "gotargclength"
// comes first so the hand-written cases keep their offsets.

// extractFunction returns the exact source of `function name(...){...}`.
func extractFunction(src, name string) (string, error) {
	start := strings.Index(src, "function "+name+"(")
	if start < 0 {
		return "", fmt.Errorf("function %s not found", name)
	}
	depth := 0
	for p := strings.IndexByte(src[start:], '{') + start; p < len(src); p++ {
		switch src[p] {
		case '\'', '"':
			q := src[p]
			for p++; p < len(src) && src[p] != q; p++ {
				if src[p] == '\\' {
					p++
				}
			}
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[start : p+1], nil
			}
		}
	}
	return "", fmt.Errorf("function %s unbalanced", name)
}

func frames(image *vm.Image, dir string, out io.Writer) error {
	section, err := os.ReadFile(filepath.Join(dir, "vm_section.js"))
	if err != nil {
		return err
	}
	pjs, err := os.ReadFile(filepath.Join(dir, "p.js"))
	if err != nil {
		return err
	}
	s := string(section)
	start := strings.Index(s, "var g=function(")
	end := strings.Index(s[max(start, 0):], ";var y=")
	if start < 0 || end < 0 {
		return fmt.Errorf("original operand decoder not found")
	}
	parts := []string{s[start:start+end] + ";"}
	for _, name := range []string{"s", "B", "h", "D", "F", "X", "G", "j"} {
		f, err := extractFunction(s, name)
		if err != nil {
			return err
		}
		parts = append(parts, f)
	}
	loop, err := extractFunction(string(pjs), "U")
	if err != nil {
		return err
	}
	trap, sentinel, err := dispatchTrap(string(pjs), image)
	if err != nil {
		return err
	}
	regen, err := regeneratorRuntime(string(pjs))
	if err != nil {
		return err
	}
	parts = append(parts, loop)
	handlers := make([]string, len(image.Handlers))
	for j, h := range image.Handlers {
		handlers[j] = h.Source
	}
	cases, err := allFrameCases(image)
	if err != nil {
		return err
	}
	data, err := json.Marshal(cases)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, `(function(){
"use strict";
var O={}, M=Promise, W=%s, L="probe_key_not_the_runtime_key", t=[], u, trace, steps, phase, events, cleanups;
var P={Q:%q,g:function(n,o){return this.Q.slice(o,o+n)}};
var y=[4,40,30,16,20,26];
%s
var original=[%s];
function depth(n){var c=0;for(var r=n.o;r&&r[1];r=r[1].o)c++;return c}
var v=%s;
u=new Proxy(original.map(function(fn,op){return function(n){
 if(++steps>2000){trace.push({error:"step limit"});return null}
 trace.push({pc:n.o[0]-1,op:op,depth:depth(n),phase:phase});
 return fn.apply(this,arguments)}}),
%s);
var cases=%s, results=[], I, pcs, c;
var RT=typeof __runtime!=="undefined"?__runtime:(typeof process!=="undefined"&&process.versions&&process.versions.node?"node":"other");
var GL=typeof globalThis!=="undefined"?globalThis:Function("return this")();
function resolve(s){
 if(s===null||typeof s!=="object")return s;
 if(s.undef)return undefined;
 if(s.label!==undefined)return c.labels[s.label];
 if(s.global){var v=GL;s.global.split(".").forEach(function(p){v=v[p]});return v}
 if(s.num!==undefined)return Number(s.num);
 if(s.special==="W")return W;
 if(s.special==="O")return O;
 if(s.fixture)return makeFixture(s.fixture);
 return s}
function getv(k){
 if(k==="events")return events.join(",");
 if(k.indexOf("scope:")===0)return I.o[1].s[Number(k.slice(6))];
 if(k.indexOf("order:")===0){var labels=k.slice(6).split(","),names={};labels.forEach(function(l){names[c.labels[l]]=l});return trace.filter(function(e){return names[e.pc]!==undefined}).map(function(e){return names[e.pc]}).join(",")}
 if(k.indexOf("s:")===0)return String(getv(k.slice(2)));
 if(k.indexOf("meta:")===0){var m=k.slice(5).split("."),f=I.o[+m[0].slice(1)],md=f==null?undefined:f[L];return md==null?undefined:md[m[1]]}
 if(k==="maxDepth")return Math.max.apply(null,trace.map(function(e){return e.depth||0}));
 if(k==="finalDepth")return trace.length?trace[trace.length-1].depth:undefined;
 if(k==="pending")return I.n!==undefined;
 if(k.indexOf(".")>0){var q=k.split(".");var base=I.o[+q[0].slice(1)];return base==null?undefined:base[q[1]]}
 return I.o[+k.slice(1)]}
%s
// String(number) differs across the reference runtimes. Retain binary64
// evidence so formatting cannot hide or manufacture a numeric mismatch.
function numberBits(value){
 if(Number.isNaN(value))return "NaN";
 var view=new DataView(new ArrayBuffer(8));view.setFloat64(0,value,false);
 return ("00000000"+view.getUint32(0,false).toString(16)).slice(-8)+( "00000000"+view.getUint32(4,false).toString(16)).slice(-8);
}
function check(expect,why,observed){
 pcs={};trace.forEach(function(e){pcs[e.pc]=1});
 for(var k in expect){
  var want=resolve(expect[k]), got;
  if(k==="visited"){got=!!pcs[c.labels[want]];want=true}
  else if(k==="notVisited"){got=!pcs[c.labels[want]];want=true}
  else if(k.indexOf("same:")===0){var sp=k.slice(5).split(",");got=getv(sp[0])===getv(sp[1])}
  else if(k.indexOf("g:")===0){got=getv(k.slice(2))===want;want=true}
  else got=getv(k);
  observed[k]=String(got);
  if(typeof got==="number")observed["binary64:"+k]=numberBits(got);
  if(!Object.is(got,want))why.push(k+": got "+String(got)+" want "+String(want));
 }
}
function record(why,before,after){
 var ok=why.length===0,skipped;
 if(!ok&&c.gojaUnsafe&&RT==="goja"){ok=true;skipped="goja deviates from ECMAScript on -0 / ToInt32 (remaining.md 1b)"}
 results.push({name:c.name,note:c.note,passed:ok,skipped:skipped,failures:why,trace:trace,checkpoints:c.checkpoints||0,before:before,after:after,events:events,referenceRuntime:RT,runtimeExpectationUsed:!!(c.runtimeExpect&&c.runtimeExpect[RT])});
}
function drain(n){return n>0?Promise.resolve().then(function(){return drain(n-1)}):undefined}
function runCases(index){
 while(index<cases.length){
  c=cases[index];t=c.words;trace=[];steps=0;phase="sync";events=[];cleanups=[];O.arg=77;
  I=h();var why=[],before={},after={};
  for(var ir in c.init||{})I.o[+ir]=resolve(c.init[ir]);
  try{U(I)}catch(x){why.push("uncaught "+String(x))}finally{for(var ci=cleanups.length-1;ci>=0;ci--)cleanups[ci]()}
  var expected=c.expect;
  if(c.runtimeExpect&&c.runtimeExpect[RT]){expected={};for(var ek in c.expect)expected[ek]=c.expect[ek];for(var ek in c.runtimeExpect[RT])expected[ek]=c.runtimeExpect[RT][ek]}
  check(expected,why,before);
  if(c.checkpoints){
   phase="microtask";
   return drain(c.checkpoints).then(function(){
    check(c.after||{},why,after);record(why,before,after);return runCases(index+1);
   });
  }
  record(why,before,after);index++;
 }
var report={reference:"original U/X/D/h/j/g and 87 handler bodies; programs assembled in Go",runtime:RT,cases:results,passed:results.every(function(r){return r.passed})};
console.log(JSON.stringify(report));
if(typeof send==="function")send(report);
return report;
}
return runCases(0);
})();
`, regen, frameTable, strings.Join(parts, "\n"), strings.Join(handlers, ","), sentinel, trap, data, researchFixtures)
	return err
}
