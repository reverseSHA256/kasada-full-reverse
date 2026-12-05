package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveKernelCase struct {
	Name        string   `json:"name"`
	Words       []int64  `json:"words"`
	Table       []uint16 `json:"table"`
	NativeThrow bool     `json:"native_throw"`
}

// All reports are complete observations; no runtime or instrumentation fields
// are excluded from the comparison. Baseline and traced scripts run separately.
func matchingLiveKernelReports(reports map[string][]byte, names []string) ([]json.RawMessage, error) {
	var expected []json.RawMessage
	var baseline []map[string]any
	for _, runtime := range []string{"node", "goja", "frida"} {
		for _, variant := range []string{"baseline", "traced"} {
			key := runtime + "-" + variant + ".json"
			var report struct{ Results []json.RawMessage }
			if err := json.Unmarshal(reports[key], &report); err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			if len(report.Results) != len(names) {
				return nil, fmt.Errorf("%s case count mismatch", key)
			}
			for i, raw := range report.Results {
				var result map[string]any
				if err := json.Unmarshal(raw, &result); err != nil {
					return nil, err
				}
				if result["name"] != names[i] || result["equivalent"] != true || !reflect.DeepEqual(result["baseline"], result["traced"]) {
					return nil, fmt.Errorf("%s case %d identity/repeat mismatch", key, i)
				}
				terminal, ok := result["baseline"].(map[string]any)
				if !ok || terminal["error"] == "string:fixture-step-limit" {
					return nil, fmt.Errorf("%s case %d incomplete", key, i)
				}
				steps, ok := result["steps"].([]any)
				if !ok {
					return nil, fmt.Errorf("%s case %d steps missing", key, i)
				}
				if variant == "baseline" {
					if len(steps) != 0 {
						return nil, fmt.Errorf("%s baseline was instrumented", key)
					}
					if runtime == "node" {
						baseline = append(baseline, result)
					} else if !reflect.DeepEqual(result, baseline[i]) {
						return nil, fmt.Errorf("%s case %d baseline differs", key, i)
					}
				} else {
					if len(steps) == 0 || !reflect.DeepEqual(result["baseline"], baseline[i]["baseline"]) {
						return nil, fmt.Errorf("%s case %d instrumentation changes outcome", key, i)
					}
					if runtime == "node" {
						expected = append(expected, raw)
					} else {
						var node map[string]any
						if err := json.Unmarshal(expected[i], &node); err != nil {
							return nil, err
						}
						if !reflect.DeepEqual(result, node) {
							return nil, fmt.Errorf("%s case %d trace differs", key, i)
						}
					}
				}
			}
		}
	}
	return expected, nil
}

func emitLiveKernelFixture(input, reference, out string) error {
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	ref, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	cases, err := liveKernelCases(ref)
	if err != nil {
		return err
	}
	names := make([]string, len(cases))
	for i, c := range cases {
		names[i] = c.Name
	}
	_, hashes, err := originalLiveKernelHelpers(string(source), false)
	if err != nil {
		return err
	}
	manifestBytes, err := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil {
		return err
	}
	var manifest map[string]any
	if err = json.Unmarshal(manifestBytes, &manifest); err != nil {
		return err
	}
	var recordedHashes map[string]string
	b, _ := json.Marshal(manifest["helper_sha256"])
	if err = json.Unmarshal(b, &recordedHashes); err != nil {
		return err
	}
	if manifest["source_sha256"] != digest(source) || manifest["reference_sha256"] != digest(ref) || !reflect.DeepEqual(hashes, recordedHashes) {
		return fmt.Errorf("kernel original helper identity mismatch")
	}
	for _, variant := range []string{"baseline", "traced"} {
		b, err := os.ReadFile(filepath.Join(out, "original-kernel-"+variant+".js"))
		if err != nil {
			return err
		}
		if manifest[variant+"_script_sha256"] != digest(b) {
			return fmt.Errorf("kernel script identity mismatch")
		}
	}
	inputs, err := os.ReadFile(filepath.Join(out, "inputs.json"))
	if err != nil {
		return err
	}
	var recorded []liveKernelCase
	if err = json.Unmarshal(inputs, &recorded); err != nil {
		return err
	}
	if !reflect.DeepEqual(cases, recorded) {
		return fmt.Errorf("kernel input identity mismatch")
	}
	reports, runtimeHashes := map[string][]byte{}, map[string]string{}
	for _, runtime := range []string{"node", "goja", "frida"} {
		for _, variant := range []string{"baseline", "traced"} {
			name := runtime + "-" + variant + ".json"
			b, err := os.ReadFile(filepath.Join(out, name))
			if err != nil {
				return err
			}
			reports[name] = b
			runtimeHashes[name] = digest(b)
		}
	}
	results, err := matchingLiveKernelReports(reports, names)
	if err != nil {
		return err
	}
	fixture := map[string]any{"source_sha256": digest(source), "reference_sha256": digest(ref), "helper_sha256": hashes, "runtime_sha256": runtimeHashes, "baseline_script_sha256": manifest["baseline_script_sha256"], "traced_script_sha256": manifest["traced_script_sha256"], "inputs": cases, "results": results, "limitation": manifest["limitation"], "comparison": "All Node/goja/QJS fields agree. Independent untouched baseline and instrumented terminal states agree; all traced fields agree across runtimes."}
	if err = writeJSON("vm/testdata/livekernel-original.json", fixture); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "verification.json"), map[string]any{"cases": len(cases), "reports": 6, "runtime_sha256": runtimeHashes, "baseline_matches_traced": true, "all_trace_fields_match": true})
}

type liveKernelAssembler struct {
	words  []int64
	table  []uint16
	labels map[string]int
	fixups map[int]string
}

func newLiveKernelAssembler() *liveKernelAssembler {
	return &liveKernelAssembler{words: []int64{125}, table: []uint16{}, labels: map[string]int{}, fixups: map[int]string{}}
}
func (a *liveKernelAssembler) emit(words ...int64) { a.words = append(a.words, words...) }
func (a *liveKernelAssembler) label(name string)   { a.labels[name] = len(a.words) }
func (a *liveKernelAssembler) target(name string)  { a.fixups[len(a.words)] = name; a.emit(0) }
func (a *liveKernelAssembler) text(value string) {
	units := vm.UTF16Units(value)
	a.emit(14, int64(len(units)), int64(len(a.table)))
	a.table = append(a.table, units...)
}
func (a *liveKernelAssembler) finish(name string, native bool) (liveKernelCase, error) {
	a.emit(0)
	for at, name := range a.fixups {
		target, ok := a.labels[name]
		if !ok {
			return liveKernelCase{}, fmt.Errorf("missing kernel label %s", name)
		}
		a.words[at] = int64(target<<1 | 1)
	}
	return liveKernelCase{Name: name, Words: a.words, Table: a.table, NativeThrow: native}, nil
}
func kernelInt(n int64) int64 { return n<<1 | 1 }
func kernelReg(n int64) int64 { return n << 5 }

func liveKernelCases(reference []byte) ([]liveKernelCase, error) {
	var original struct {
		Handlers []struct {
			Opcode int
			Source string
		}
	}
	if err := json.Unmarshal(reference, &original); err != nil {
		return nil, err
	}
	plus := -1
	for _, handler := range original.Handlers {
		if handler.Source == "function(n,e,a,v,i,o){a(n,e(n)+e(n))}" {
			plus = handler.Opcode
			break
		}
	}
	if plus < 0 {
		return nil, fmt.Errorf("original tagged addition source unavailable")
	}
	cases := []liveKernelCase{}
	add := func(name string, a *liveKernelAssembler, native bool) error {
		c, err := a.finish(name, native)
		if err != nil {
			return err
		}
		cases = append(cases, c)
		return nil
	}
	a := newLiveKernelAssembler()
	a.emit(123, kernelInt(7), kernelReg(4), 123, kernelInt(9), kernelReg(5), int64(plus), kernelReg(4), kernelReg(5), kernelReg(2), 125)
	if err := add("primitive", a, false); err != nil {
		return nil, err
	}
	a = newLiveKernelAssembler()
	a.emit(123)
	a.text("😀")
	a.emit(kernelReg(4), int64(plus), kernelReg(4))
	a.text("A")
	a.emit(kernelReg(2), 125)
	if err := add("unicode", a, false); err != nil {
		return nil, err
	}
	a = newLiveKernelAssembler()
	a.emit(128, kernelInt(5), 117, kernelInt(5), kernelInt(31), 161, kernelInt(5), kernelReg(2), 125)
	if err := add("scope", a, false); err != nil {
		return nil, err
	}
	a = newLiveKernelAssembler()
	a.emit(113, kernelInt(1))
	a.target("yes")
	a.emit(123, kernelInt(7), kernelReg(2), 140)
	a.target("end")
	a.label("yes")
	a.emit(123, kernelInt(9), kernelReg(2))
	a.label("end")
	a.emit(125)
	if err := add("conditional", a, false); err != nil {
		return nil, err
	}
	closure := func(a *liveKernelAssembler) {
		a.emit(82)
		a.target("function")
		a.text("named")
		a.emit(kernelInt(1), kernelReg(4))
	}
	apply := func(a *liveKernelAssembler, count int) {
		a.emit(185, kernelInt(int64(count)), kernelReg(5))
		if count != 0 {
			a.emit(121, kernelReg(5), kernelInt(0), kernelInt(11))
		}
		a.emit(167, 20, kernelReg(4), kernelReg(5))
	}
	a = newLiveKernelAssembler()
	closure(a)
	apply(a, 1)
	a.emit(125)
	a.label("function")
	a.emit(int64(plus), kernelReg(4), kernelInt(1), kernelReg(6), 39, kernelReg(6))
	if err := add("fast-call", a, false); err != nil {
		return nil, err
	}
	a = newLiveKernelAssembler()
	closure(a)
	a.emit(64, kernelReg(4), kernelInt(7), kernelReg(2), 125)
	a.label("function")
	a.emit(int64(plus), kernelReg(4), kernelInt(1), kernelReg(6), 39, kernelReg(6))
	if err := add("native-call", a, false); err != nil {
		return nil, err
	}
	a = newLiveKernelAssembler()
	a.emit(187)
	a.target("catch")
	a.emit(66, kernelInt(53), 125)
	a.label("catch")
	a.emit(168, kernelReg(2), 94, 125)
	if err := add("vm-catch", a, false); err != nil {
		return nil, err
	}
	a = newLiveKernelAssembler()
	a.emit(187)
	a.target("catch")
	a.emit(186, kernelReg(4), kernelReg(2), 125)
	a.label("catch")
	a.emit(168, kernelReg(2), 94, 125)
	if err := add("native-catch", a, true); err != nil {
		return nil, err
	}
	a = newLiveKernelAssembler()
	a.emit(187)
	a.target("catch")
	closure(a)
	a.emit(64, kernelReg(4), kernelInt(7), kernelReg(2), 125)
	a.label("catch")
	a.emit(168, kernelReg(2), 94, 125)
	a.label("function")
	a.emit(66, kernelInt(53))
	if err := add("throw-crosses-native-closure", a, false); err != nil {
		return nil, err
	}
	a = newLiveKernelAssembler()
	closure(a)
	apply(a, 0)
	a.emit(125)
	a.label("function")
	a.emit(14)
	a.target("finally")
	a.emit(39, kernelInt(7))
	a.label("finally")
	// Original j() re-enters y while it is truthy. The finally epilogue must
	// clear that address before opcode 86 resumes the parked return.
	a.emit(123, kernelInt(9), kernelReg(5), 14, kernelInt(0), 86, kernelInt(5))
	if err := add("return-finally", a, false); err != nil {
		return nil, err
	}
	a = newLiveKernelAssembler()
	a.emit(187)
	a.target("catch")
	closure(a)
	apply(a, 0)
	a.emit(125)
	a.label("catch")
	a.emit(168, kernelReg(2), 125)
	a.label("function")
	a.emit(14)
	a.target("finally")
	a.emit(66, kernelInt(53))
	a.label("finally")
	a.emit(123, kernelInt(99), kernelReg(2), 77)
	if err := add("throw-skips-finally", a, false); err != nil {
		return nil, err
	}
	a = newLiveKernelAssembler()
	a.emit(13, kernelReg(4), 134, kernelReg(4), 26, 0x7ff00000, 0, kernelReg(5), 121, kernelReg(5), kernelInt(123), kernelInt(int64(plus)), 123, kernelInt(2), kernelInt(3), kernelReg(2), 125)
	if err := add("mutable-dispatch", a, false); err != nil {
		return nil, err
	}
	for _, caught := range []bool{true, false} {
		a = newLiveKernelAssembler()
		a.emit(187)
		a.target("catch")
		if caught {
			a.emit(140, kernelInt(999))
		} else {
			a.emit(189)
		}
		a.emit(125)
		a.label("catch")
		a.emit(168, kernelReg(4), 134, kernelReg(4))
		a.text("name")
		a.emit(kernelReg(2), 125)
		name := "lookup-error-escapes"
		if caught {
			name = "invalid-call-caught"
		}
		if err := add(name, a, false); err != nil {
			return nil, err
		}
	}
	return cases, nil
}

const liveKernelHarness = `var exports={};DISPATCH_MODULE
(function(){var cases=CASES,results=[];
function run(data,traced){var t=data.words.slice(),c=t.length,P={b:String.fromCharCode.apply(null,data.table)},g=[14,2,44,8,20,26],s=globalThis,M=Promise,W={},L="metadata",u=exports.create(t,c),steps=[],stack=[],frames=new WeakMap(),nextFrame=0;P.W=function(e,n){return P.b.slice(n,n+e)};
HELPERS
var I=h(),initial=I.R,root=I.R[1],mapping=u[Infinity];u[NaN](147);if(data.native_throw)I.R[4]=function(){throw 53};
function frameID(frame){if(!frames.has(frame))frames.set(frame,++nextFrame);return frames.get(frame)}
function wire(value){if(value===null)return {kind:"null"};var kind=typeof value;if(kind==="number"){var b=new ArrayBuffer(8),d=new DataView(b),bits="";d.setFloat64(0,value,false);for(var j=0;j<8;j++)bits+=d.getUint8(j).toString(16).padStart(2,"0");return {kind:kind,bits:bits}}if(kind==="string"){var units=[];for(var j=0;j<value.length;j++)units.push(value.charCodeAt(j));return {kind:kind,units:units}}if(kind==="boolean")return {kind:kind,boolean:value};if(kind==="object"){if(value===s)return {kind:"global"};if(value===u)return {kind:"dispatch"};if(value===mapping)return {kind:"mapping"};if(value instanceof Error)return {kind:"error",name:value.name};return {kind:Array.isArray(value)?"array":"object"}}return {kind:kind}}
function errorWire(value){return value&&value.name?"error:"+value.name:typeof value+":"+String(value)}
if(traced){var tagged=X,raw=G,store=B;
X=function(e){var frame=e.R,pc=frame[0],value,threw=true;try{value=tagged(e);threw=false;return value}finally{if(stack.length)stack[stack.length-1].reads.push({kind:"value",pc:wire(pc),end:wire(frame[0]),value:wire(value),threw:threw})}};
G=function(e){var frame=e.R,pc=frame[0],value,threw=true;try{value=raw(e);threw=false;return value}finally{if(stack.length)stack[stack.length-1].reads.push({kind:"register",pc:wire(pc),end:wire(frame[0]),value:wire(value),threw:threw})}};
B=function(e,value){var frame=e.R,pc=frame[0],threw=true;try{var result=store(e,value);threw=false;return result}finally{if(stack.length)stack[stack.length-1].reads.push({kind:"destination",pc:wire(pc),end:wire(frame[0]),value:wire(value),threw:threw})}};
}
var error="";try{m(I)}catch(e){error=errorWire(e)}
function registers(frame){return Object.getOwnPropertyNames(frame).filter(function(k){return /^(0|[1-9][0-9]*)$/.test(k)}).map(function(k){return {index:Number(k),value:wire(frame[k])}})}
function slots(object){return Object.keys(object).map(function(k){return {key:k,value:wire(object[k])}})}
return {name:data.name,error:error,registers:registers(I.R),initial_registers:registers(initial),slots:slots(root.v),pending:wire(I.U),steps:steps};}
for(var data of cases){var baseline=run(data,false),traced=run(data,true);var baselineSteps=baseline.steps,tracedSteps=traced.steps;delete baseline.steps;delete traced.steps;results.push({name:data.name,baseline:baseline,traced:traced,steps:tracedSteps,equivalent:JSON.stringify(baseline)===JSON.stringify(traced)})}
var report={results:results};if(typeof __callReport==="function")__callReport(report);else console.log(JSON.stringify(report));})();
`

func originalLiveKernelHelpers(source string, traced bool) (string, map[string]string, error) {
	var helpers strings.Builder
	hashes := map[string]string{}
	const tableProvider = "P.W=function(e,n){return P.b.slice(n,n+e)}"
	if strings.Count(source, tableProvider) != 1 {
		return "", nil, fmt.Errorf("original runtime string-table provider absent")
	}
	hashes["P.W"] = digest([]byte(tableProvider))
	for _, name := range []string{"f", "p", "h", "D", "B", "X", "j", "G"} {
		text, err := liveControlHelper(source, name)
		if err != nil {
			return "", nil, err
		}
		hashes[name] = digest([]byte(text))
		helpers.WriteString(text)
		helpers.WriteByte('\n')
	}
	const operand = "var U=function t(h,a,n,e)"
	start := strings.Index(source, operand)
	if start < 0 || strings.Count(source, operand) != 1 {
		return "", nil, fmt.Errorf("original live operand reader absent")
	}
	open := start + strings.IndexByte(source[start:], '{')
	body, err := originalBalancedExpression(source, open, '{', '}')
	if err != nil {
		return "", nil, err
	}
	reader := operand + body + ";"
	if !strings.HasPrefix(source[open+len(body):], ";var g=[14,2,44,8,20,26]") {
		return "", nil, fmt.Errorf("original operand-reader boundary mismatch")
	}
	hashes["U"] = digest([]byte(reader))
	helpers.WriteString(reader)
	helpers.WriteByte('\n')
	const loop = "function m(e){var n=[s,[M,W],t,u]"
	start = strings.Index(source, loop)
	if start < 0 || strings.Count(source, loop) != 1 {
		return "", nil, fmt.Errorf("original live loop absent")
	}
	open = start + strings.IndexByte(source[start:], '{')
	body, err = originalBalancedExpression(source, open, '{', '}')
	if err != nil {
		return "", nil, err
	}
	m := "function m(e)" + body
	hashes["m"] = digest([]byte(m))
	if traced {
		const dispatch = "i=u[t[e.R[0]++]];"
		const invoke = "var N=i(e,X,B,f,n,r);"
		if strings.Count(m, dispatch) != 1 || strings.Count(m, invoke) != 1 {
			return "", nil, fmt.Errorf("original loop instrumentation boundary mismatch")
		}
		m = strings.Replace(m, dispatch, `var step={sequence:steps.length,pc:wire(e.R[0]),opcode:wire(t[e.R[0]]),frame:frameID(e.R),source:"",reads:[],halt:false,error:"",lookup_error:""};steps.push(step);if(steps.length>4000)throw "fixture-step-limit";try{i=u[t[e.R[0]++]];if(typeof i==="function")step.source=Function.prototype.toString.call(i)}catch(error){step.lookup_error=errorWire(error);step.next_pc=wire(e.R[0]);step.frame_after=frameID(e.R);throw error}`, 1)
		m = strings.Replace(m, invoke, `var N;stack.push(step);try{N=i(e,X,B,f,n,r);step.halt=N===null}catch(error){step.error=errorWire(error);throw error}finally{stack.pop();step.next_pc=wire(e.R[0]);step.frame_after=frameID(e.R)}`, 1)
	}
	helpers.WriteString(m)
	return helpers.String(), hashes, nil
}

func liveKernelProbes(input, reference, out string) error {
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	ref, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	cases, err := liveKernelCases(ref)
	if err != nil {
		return err
	}
	module, _, err := originalDispatchModule(string(source))
	if err != nil {
		return err
	}
	baseline, hashes, err := originalLiveKernelHelpers(string(source), false)
	if err != nil {
		return err
	}
	traced, _, err := originalLiveKernelHelpers(string(source), true)
	if err != nil {
		return err
	}
	// Both variants share the exact reader/control helpers. Only the traced m
	// body and labelled reader wrappers differ; baseline execution is unchanged.
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	caseJSON, _ := json.Marshal(cases)
	baseScript := strings.NewReplacer("DISPATCH_MODULE", module, "CASES", string(caseJSON), "HELPERS", baseline).Replace(liveKernelHarness)
	traceScript := strings.NewReplacer("DISPATCH_MODULE", module, "CASES", string(caseJSON), "HELPERS", traced).Replace(liveKernelHarness)
	// Run the baseline in one helper factory and the instrumented variant in a
	// separate copy, then compare their complete terminal states by case.
	baseScript = strings.Replace(baseScript, "var baseline=run(data,false),traced=run(data,true);", "var baseline=run(data,false),traced=run(data,false);", 1)
	traceScript = strings.Replace(traceScript, "var baseline=run(data,false),traced=run(data,true);", "var baseline=run(data,true),traced=run(data,true);", 1)
	for _, variant := range []struct{ Name, Script string }{{"traced", traceScript}, {"baseline", baseScript}} {
		path := filepath.Join(out, "original-kernel-"+variant.Name+".js")
		if err = os.WriteFile(path, []byte(variant.Script), 0600); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		data, runErr := exec.CommandContext(ctx, "node", path).Output()
		cancel()
		if runErr != nil {
			if failure, ok := runErr.(*exec.ExitError); ok {
				_ = os.WriteFile(filepath.Join(out, variant.Name+"-failed.log"), failure.Stderr, 0600)
			}
			return runErr
		}
		if !json.Valid(data) {
			return fmt.Errorf("invalid original kernel report")
		}
		if err = os.WriteFile(filepath.Join(out, "node-"+variant.Name+".json"), data, 0600); err != nil {
			return err
		}
		goja, err := runGojaReference(variant.Script)
		if err != nil {
			return err
		}
		if err = os.WriteFile(filepath.Join(out, "goja-"+variant.Name+".json"), goja, 0600); err != nil {
			return err
		}
	}
	if err = writeJSON(filepath.Join(out, "inputs.json"), cases); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{"source_sha256": digest(source), "reference_sha256": digest(ref), "helper_sha256": hashes, "baseline_script_sha256": digest([]byte(baseScript)), "traced_script_sha256": digest([]byte(traceScript)), "cases": len(cases), "limitation": "Synthetic programs execute the original live VM loop/helpers and encrypted dispatcher. Baseline is unchanged; traced loop/reader wrappers are derived instrumentation. Not original application input, browser behavior or header production."})
}
