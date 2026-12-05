package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveGlobalArg struct {
	Kind string `json:"kind"`
	Text string `json:"text,omitempty"`
	Bits string `json:"bits,omitempty"`
}
type liveGlobalCase struct {
	Method string          `json:"method"`
	Args   []liveGlobalArg `json:"args"`
}

func liveGlobalCases() map[string]liveGlobalCase {
	result := map[string]liveGlobalCase{}
	str := func(s string) liveGlobalArg { return liveGlobalArg{Kind: "string", Text: s} }
	num := func(n float64) liveGlobalArg {
		return liveGlobalArg{Kind: "number", Bits: fmt.Sprintf("%016x", math.Float64bits(n))}
	}
	add := func(name, method string, args ...liveGlobalArg) {
		if args == nil {
			args = []liveGlobalArg{}
		}
		result[name] = liveGlobalCase{method, args}
	}
	for _, method := range []string{"parseFloat", "parseInt"} {
		for i, s := range []string{"", "  \t\uFEFF-0xyz", "+12.34e+2tail", ".5more", "1e+", "-Infinitytail", "Infinityx", "0x10", "0b11", "08", "1_2", "NaN", "  +.x", ".e1", "-1e309", "1e-9999", "900719925474099267", "1234567890123456789012345678901234567890", "\u008512", "\u202812.5", "1.2.3"} {
			add(fmt.Sprintf("%s-text-%02d", method, i), method, str(s))
		}
		add(method+"-empty", method)
		add(method+"-undefined", method, liveGlobalArg{Kind: "undefined"})
		add(method+"-null", method, liveGlobalArg{Kind: "null"})
		add(method+"-boolean", method, liveGlobalArg{Kind: "boolean"})
		add(method+"-symbol", method, liveGlobalArg{Kind: "symbol"})
		add(method+"-object", method, liveGlobalArg{Kind: "object-string", Text: " 12.5 "})
		add(method+"-throw", method, liveGlobalArg{Kind: "throw"})
	}
	for i, p := range []struct {
		text  string
		radix float64
	}{{"0xff", 0}, {"-0Xf", 16}, {"0x10", 10}, {"1012", 2}, {"z!", 36}, {"10", 1}, {"10", 37}, {"10", math.NaN()}, {"11", 4294967298}, {"0x", 0}, {"-000", 10}, {"zzzzzzzzzzzzzzzzzzzzzzzz", 36}, {"20000000000001", 16}} {
		add(fmt.Sprintf("parseInt-radix-%02d", i), "parseInt", str(p.text), num(p.radix))
	}
	add("parseInt-radix-object", "parseInt", liveGlobalArg{Kind: "object-string", Text: "12"}, liveGlobalArg{Kind: "object-number", Bits: num(8).Bits})
	add("parseInt-radix-throw", "parseInt", liveGlobalArg{Kind: "object-string", Text: "12"}, liveGlobalArg{Kind: "throw"})
	for _, method := range []string{"isFinite", "isNaN"} {
		for i, a := range []liveGlobalArg{num(math.NaN()), num(math.Inf(1)), num(math.Inf(-1)), num(math.Copysign(0, -1)), num(12), str(""), str("12.5"), str("NaN"), {Kind: "null"}, {Kind: "undefined"}, {Kind: "boolean"}, {Kind: "symbol"}, {Kind: "object-string", Text: "12.5"}, {Kind: "throw"}} {
			add(fmt.Sprintf("%s-%02d", method, i), method, a)
		}
	}
	return result
}

const liveGlobalsHarness = `(function(){var pool={},results=[],s=globalThis,specs=GLOBAL_CASES;
function run(op,mode){var spec=specs[mode],events=[],consumed=0,state={R:[1,{},"old"]},error="",returned;
function decode(arg,index){if(arg.kind==="undefined")return undefined;if(arg.kind==="null")return null;if(arg.kind==="boolean")return true;if(arg.kind==="string")return arg.text||"";if(arg.kind==="symbol")return Symbol("arg");if(arg.kind==="object-string"||arg.kind==="object-number"||arg.kind==="throw")return {[Symbol.toPrimitive]:function(hint){events.push("convert:"+index+":"+hint);if(arg.kind==="throw")throw 53;return decode({kind:arg.kind==="object-string"?"string":"number",text:arg.text,bits:arg.bits},index)}};var buffer=new ArrayBuffer(8),d=new DataView(buffer);d.setUint32(0,parseInt(arg.bits.slice(0,8),16),false);d.setUint32(4,parseInt(arg.bits.slice(8),16),false);return d.getFloat64(0,false)}
function wire(value){var kind=typeof value;if(kind==="boolean")return {kind:kind,value:value};if(kind==="number"){if(value!==value)return {kind:kind,special:"nan"};var buffer=new ArrayBuffer(8),d=new DataView(buffer),bits="";d.setFloat64(0,value,false);for(var i=0;i<8;i++)bits+=d.getUint8(i).toString(16).padStart(2,"0");return {kind:kind,bits:bits}}return {kind:kind}}
var args=spec.args.map(decode),input=[undefined,globalThis[spec.method],args];try{pool[op](state,function(){events.push("read:value");return input[consumed++]},function(){throw "unexpected destination"},null,null,[null,null,null,null,"metadata"]);returned=state.R[2]}catch(e){error=e&&e.name?"error:"+e.name:typeof e+":"+String(e)}results.push({opcode:op,mode:mode,events:events,consumed:consumed,result:wire(returned),error:error});}
`

func liveGlobalSpecs() map[int][]string {
	names := []string{}
	for name := range liveGlobalCases() {
		names = append(names, name)
	}
	sort.Strings(names)
	return map[int][]string{167: names}
}
func liveGlobalProbes(input, reference, out string) error {
	b, _ := json.Marshal(liveGlobalCases())
	return liveHandlerProbes(input, reference, out, strings.Replace(liveGlobalsHarness, "GLOBAL_CASES", string(b), 1), liveGlobalSpecs())
}
func emitLiveGlobalFixture(input, reference, out string) error {
	if err := emitLiveProfiledHandlerFixture(input, reference, out, "liveglobals-original.json", liveGlobalSpecs(), func(source string) bool { _, ok := vm.CompileLiveHandler(source); return ok }, "Original parseFloat/parseInt/isFinite/isNaN through original native apply handler; synthetic inputs with exact non-NaN binary64 results and observable conversions/throws. Whole alternate runtime profiles retained; no SDK/header equivalence inferred."); err != nil {
		return err
	}
	path := filepath.Join("vm/testdata", "liveglobals-original.json")
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var f map[string]any
	if err = json.Unmarshal(b, &f); err != nil {
		return err
	}
	f["inputs"] = liveGlobalCases()
	return writeJSON(path, f)
}
