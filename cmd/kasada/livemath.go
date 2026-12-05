package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveMathArg struct {
	Kind string `json:"kind"`
	Bits string `json:"bits,omitempty"`
}
type liveMathCase struct {
	Method string        `json:"method"`
	Args   []liveMathArg `json:"args"`
}

func liveMathCases() map[string]liveMathCase {
	number := func(n float64) liveMathArg {
		return liveMathArg{Kind: "number", Bits: fmt.Sprintf("%016x", math.Float64bits(n))}
	}
	result := map[string]liveMathCase{}
	add := func(name, method string, numbers ...float64) {
		args := []liveMathArg{}
		for _, n := range numbers {
			args = append(args, number(n))
		}
		result[name] = liveMathCase{method, args}
	}
	bases := []float64{math.NaN(), math.Inf(-1), -2, -1, math.Copysign(0, -1), 0, 0.5, 1, 2, math.Inf(1), 123.4}
	exponents := []float64{math.NaN(), math.Inf(-1), -3, -0.5, math.Copysign(0, -1), 0, 0.5, 2, 3, math.Inf(1)}
	for i, x := range bases {
		for j, y := range exponents {
			add(fmt.Sprintf("pow-%02d-%02d", i, j), "pow", x, y)
		}
	}
	// Deterministic finite inputs exercise ordinary rounding, rather than only
	// the special values and isolated mismatches that motivated the port.
	seed := uint32(0x5312ab9d)
	for i := 0; i < 256; i++ {
		seed = seed*1664525 + 1013904223
		x := 0.01 + float64(seed%1000000)/7919
		seed = seed*1664525 + 1013904223
		y := float64(int32(seed%200001)-100000) / 1024
		add(fmt.Sprintf("pow-finite-%03d", i), "pow", x, y)
	}
	for _, method := range []string{"abs", "ceil", "floor", "round", "sign", "trunc"} {
		for i, n := range []float64{math.NaN(), math.Inf(-1), math.Inf(1), math.Copysign(0, -1), 0, -0.5, -0.1, 0.49999999999999994, 0.5, 1.5, -1.5, 4503599627370495.5} {
			add(fmt.Sprintf("%s-%02d", method, i), method, n)
		}
	}
	for _, method := range []string{"min", "max"} {
		add(method+"-empty", method)
		add(method+"-zeros", method, 0, math.Copysign(0, -1))
		add(method+"-zeros-reverse", method, math.Copysign(0, -1), 0)
		add(method+"-numbers", method, 7, -3, 11)
		add(method+"-infinity", method, math.Inf(1), math.Inf(-1))
		add(method+"-nan", method, 3, math.NaN(), 7)
	}
	for i, args := range [][]float64{{}, {-3}, {3, 4}, {1e200, 1e200}, {1e-200, 1e-200}, {math.Inf(1), math.NaN()}, {math.NaN(), 1}, {math.Copysign(0, -1), 0}, {1, 1, 1}, {0.1, 0.2, 0.3}} {
		add(fmt.Sprintf("hypot-%02d", i), "hypot", args...)
	}
	for _, method := range []string{"pow", "min", "max", "hypot"} {
		result[method+"-coercion"] = liveMathCase{method, []liveMathArg{{Kind: "object", Bits: number(3).Bits}, {Kind: "object", Bits: number(4).Bits}}}
		result[method+"-symbol"] = liveMathCase{method, []liveMathArg{number(3), {Kind: "symbol"}}}
	}
	for _, method := range []string{"min", "max", "hypot"} {
		result[method+"-nan-then-throw"] = liveMathCase{method, []liveMathArg{number(math.NaN()), {Kind: "throw"}}}
	}
	return result
}

const liveMathHarness = `(function(){var pool={},results=[],s=globalThis,specs=MATH_CASES;
function run(op,mode){var spec=specs[mode],events=[],consumed=0,state={R:[1,{},"old"]},error="",returned;
function decode(arg,index){if(arg.kind==="symbol")return Symbol("arg");if(arg.kind==="object"||arg.kind==="throw")return {valueOf:function(){events.push("convert:"+index);if(arg.kind==="throw")throw 53;return decode({kind:"number",bits:arg.bits},index)}};var buffer=new ArrayBuffer(8),d=new DataView(buffer);d.setUint32(0,parseInt(arg.bits.slice(0,8),16),false);d.setUint32(4,parseInt(arg.bits.slice(8),16),false);return d.getFloat64(0,false)}
function wire(value){var kind=typeof value;if(kind==="number"){if(value!==value)return {kind:kind,special:"nan"};var buffer=new ArrayBuffer(8),d=new DataView(buffer),bits="";d.setFloat64(0,value,false);for(var i=0;i<8;i++)bits+=d.getUint8(i).toString(16).padStart(2,"0");return {kind:kind,bits:bits}}return {kind:kind}}
var args=spec.args.map(decode),input=[Math,Math[spec.method],args];try{pool[op](state,function(){events.push("read:value");return input[consumed++]},function(){throw "unexpected destination"},null,null,[null,null,null,null,"metadata"]);returned=state.R[2]}catch(e){error=e&&e.name?"error:"+e.name:typeof e+":"+String(e)}results.push({opcode:op,mode:mode,events:events,consumed:consumed,result:wire(returned),error:error});}
`

func liveMathSpecs() map[int][]string {
	names := []string{}
	for name := range liveMathCases() {
		names = append(names, name)
	}
	sort.Strings(names)
	return map[int][]string{167: names}
}
func liveMathProbes(input, reference, out string) error {
	b, _ := json.Marshal(liveMathCases())
	if err := liveHandlerProbes(input, reference, out, strings.Replace(liveMathHarness, "MATH_CASES", string(b), 1), liveMathSpecs()); err != nil {
		return err
	}
	command := []string{"node", "--no-use-std-math-pow", filepath.Join(out, "original-calls.js")}
	data, err := exec.Command(command[0], command[1:]...).Output()
	if err != nil {
		return err
	}
	if !json.Valid(data) {
		return fmt.Errorf("invalid legacy native math report")
	}
	if err = os.WriteFile(filepath.Join(out, "node-legacy.json"), data, 0600); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "legacy-profile-command.json"), map[string]any{"command": command, "sha256": digest(data), "scope": "Same original handler/script; explicit V8 legacy native pow flag. Separate from the default Node baseline."})
}
func emitLiveMathFixture(input, reference, out string) error {
	if err := emitLiveProfiledHandlerFixture(input, reference, out, "livemath-original.json", liveMathSpecs(), func(source string) bool { _, ok := vm.CompileLiveHandler(source); return ok }, "Original native Math methods through the unchanged original apply handler. Inputs are synthetic binary64 values, objects and Symbols. NaNs use SameValue, all other numbers retain bits. Whole runtime profiles are separate; no application or universal libm equivalence is asserted."); err != nil {
		return err
	}
	path := "vm/testdata/livemath-original.json"
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var fixture map[string]any
	if err = json.Unmarshal(b, &fixture); err != nil {
		return err
	}
	fixture["inputs"] = liveMathCases()
	legacy, err := os.ReadFile(filepath.Join(out, "node-legacy.json"))
	if err != nil {
		return err
	}
	var report struct{ Results []json.RawMessage }
	if err = json.Unmarshal(legacy, &report); err != nil {
		return err
	}
	if len(report.Results) != len(liveMathCases()) {
		return fmt.Errorf("incomplete legacy math profile")
	}
	seen := map[string]bool{}
	for _, raw := range report.Results {
		var id struct {
			Opcode int
			Mode   string
		}
		if err = json.Unmarshal(raw, &id); err != nil {
			return err
		}
		if _, ok := liveMathCases()[id.Mode]; !ok || seen[id.Mode] || id.Opcode != 167 {
			return fmt.Errorf("invalid legacy math profile case")
		}
		seen[id.Mode] = true
	}
	fixture["native_profiles"] = map[string]any{"node-legacy": report.Results}
	fixture["legacy_profile_sha256"] = digest(legacy)
	return writeJSON(path, fixture)
}
