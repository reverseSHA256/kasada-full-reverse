package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// Observe data descriptors and the native Function result without replacing the
// constructor, changing its identity, or patching any original handler body.
const bootstrapFunctionInputObserver = `var functionCalls=[],functionReadValues=new WeakMap(),functionStepCalls=new WeakMap(),originalFunction=Function;
function functionArgument(value,depth){if(!Array.isArray(value))return wire(value);if(depth>4)throw new Error("observer nesting limit");var len=Object.getOwnPropertyDescriptor(value,"length");if(!len||!("value"in len)||len.value>128)throw new Error("observer array boundary");var elements=[];for(var k=0;k<len.value;k++){var p=Object.getOwnPropertyDescriptor(value,String(k));if(!p||!("value"in p))throw new Error("observer requires own array data");elements.push(functionArgument(p.value,depth+1))}return {kind:"array",elements:elements}}
function observeFunctionRead(step,value){var values=functionReadValues.get(step);if(!values)functionReadValues.set(step,values=[]);values.push(value);if(values.length!==3||(values[1]!==originalFunction&&values[0]!==originalFunction&&step.sequence!==11213)||!Array.isArray(value))return;var length=Object.getOwnPropertyDescriptor(value,"length"),args=[];if(!length||!("value"in length))throw new Error("observer array length unavailable");for(var j=0;j<length.value;j++){var d=Object.getOwnPropertyDescriptor(value,String(j));if(!d||!("value"in d))throw new Error("observer requires own data arguments");args.push(functionArgument(d.value,0))}var call={sequence:step.sequence,pc:step.pc,receiver:wire(values[0]),receiver_is_Function:values[0]===originalFunction,target_is_Function:values[1]===originalFunction,receiver_source:typeof values[0]==="function"?Function.prototype.toString.call(values[0]):null,target_source:typeof values[1]==="function"?Function.prototype.toString.call(values[1]):null,arguments:args};functionCalls.push(call);functionStepCalls.set(step,call)}
function completeFunctionCall(step,e){var call=functionStepCalls.get(step);if(!call)return;call.error=step.error;if(step.error)return;var result=e.R[2];call.result=wire(result);if(typeof result==="function"){call.source=Function.prototype.toString.call(result);var name=Object.getOwnPropertyDescriptor(result,"name"),length=Object.getOwnPropertyDescriptor(result,"length");call.name=name&&"value"in name?wire(name.value):null;call.length=length&&"value"in length?wire(length.value):null}}
`

func probeLiveFunctionInputs(input, reference, prior, out string) error {
	if err := verifyLiveBootstrapKernel(input, reference, prior); err != nil {
		return err
	}
	oldScript, err := os.ReadFile(filepath.Join(prior, "original-bootstrap-traced.js"))
	if err != nil {
		return err
	}
	script := string(oldScript)
	const reader = `X=function(e){var frame=e.R,pc=frame[0],value,threw=true;try{value=tagged(e);threw=false;return value}finally{if(stack.length)stack[stack.length-1].reads.push({kind:"value",pc:wire(pc),end:wire(frame[0]),value:wire(value),threw:threw})}};`
	const complete = `finally{stack.pop();step.next_pc=wire(e.R[0]);step.frame_after=frameID(e.R)}`
	const result = `return {host_events:hostEvents,name:data.name,error:error,`
	for _, marker := range []string{reader, complete, result, "if(traced){var tagged=X,raw=G,store=B;"} {
		if strings.Count(script, marker) != 1 {
			return fmt.Errorf("original Function observer boundary count mismatch")
		}
	}
	script = strings.Replace(script, "if(traced){var tagged=X,raw=G,store=B;", bootstrapFunctionInputObserver+"if(traced){var tagged=X,raw=G,store=B;", 1)
	script = strings.Replace(script, reader, strings.Replace(reader, `})}};`, `});if(!threw&&stack.length)observeFunctionRead(stack[stack.length-1],value)}};`, 1), 1)
	script = strings.Replace(script, complete, `finally{completeFunctionCall(step,e);stack.pop();step.next_pc=wire(e.R[0]);step.frame_after=frameID(e.R)}`, 1)
	script = strings.Replace(script, result, `return {function_calls:functionCalls,host_events:hostEvents,name:data.name,error:error,`, 1)
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	path := filepath.Join(out, "original-function-inputs.js")
	if err = os.WriteFile(path, []byte(script), 0600); err != nil {
		return err
	}
	if err = preprocess(path, filepath.Join(out, "preprocess")); err != nil {
		return err
	}
	if err = astRun([]string{path}, filepath.Join(out, "babel")); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	observed, err := exec.CommandContext(ctx, "node", path).Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			_ = os.WriteFile(filepath.Join(out, "node-failed.log"), exit.Stderr, 0600)
		}
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), observed, 0600); err != nil {
		return err
	}
	oldReport, err := os.ReadFile(filepath.Join(prior, "node-traced.json"))
	if err != nil {
		return err
	}
	var actual, expected map[string]any
	if err = json.Unmarshal(observed, &actual); err != nil {
		return err
	}
	if err = json.Unmarshal(oldReport, &expected); err != nil {
		return err
	}
	rows, ok := actual["results"].([]any)
	if !ok || len(rows) != 1 {
		return fmt.Errorf("Function observer report shape mismatch")
	}
	row := rows[0].(map[string]any)
	baseline := row["baseline"].(map[string]any)
	traced := row["traced"].(map[string]any)
	calls := traced["function_calls"]
	if !reflect.DeepEqual(calls, baseline["function_calls"]) {
		return fmt.Errorf("Function observer repeated observations disagree")
	}
	delete(baseline, "function_calls")
	delete(traced, "function_calls")
	if !reflect.DeepEqual(actual, expected) {
		return fmt.Errorf("Function observer changes pre-existing trace or terminal fields")
	}
	if err = writeJSON(filepath.Join(out, "function-calls.json"), calls); err != nil {
		return err
	}
	callRows, ok := calls.([]any)
	if !ok {
		return fmt.Errorf("Function observation list missing")
	}
	for i, row := range callRows {
		call := row.(map[string]any)
		text, ok := call["source"].(string)
		if !ok {
			continue
		}
		generated := filepath.Join(out, fmt.Sprintf("generated-function-%d.js", i))
		if err = os.WriteFile(generated, []byte(text), 0600); err != nil {
			return err
		}
		if err = preprocess(generated, filepath.Join(out, fmt.Sprintf("generated-%d-tools", i))); err != nil {
			return err
		}
		if err = astRun([]string{generated}, filepath.Join(out, fmt.Sprintf("generated-%d-babel", i))); err != nil {
			return err
		}
	}
	return writeJSON(filepath.Join(out, "verification.json"), map[string]any{"all_prior_fields_unchanged": true, "prior_script_sha256": digest(oldScript), "observer_script_sha256": digest([]byte(script)), "observer_sha256": digest([]byte(bootstrapFunctionInputObserver)), "prior_report_sha256": digest(oldReport), "report_sha256": digest(observed), "limitation": "Descriptor-only Function input/result observations in the declared Node iframe host. Original helpers/handlers and constructor identity remain unchanged. Coarse trace agreement is not full heap/browser equivalence."})
}

func verifyLiveFunctionModule(input, reference, out string) error {
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	var calls []struct {
		Sequence           int
		ReceiverIsFunction bool   `json:"receiver_is_Function"`
		TargetSource       string `json:"target_source"`
		Source, Error      string
		Arguments          []struct {
			Kind     string
			Elements []struct {
				Kind  string
				Units []uint16
			}
		}
	}
	if err = json.Unmarshal(b, &calls); err != nil {
		return err
	}
	if len(calls) != 1 || calls[0].Sequence != 11213 || !calls[0].ReceiverIsFunction || calls[0].TargetSource != "function apply() { [native code] }" || calls[0].Error != "" || len(calls[0].Arguments) != 2 || calls[0].Arguments[0].Kind != "null" || calls[0].Arguments[1].Kind != "array" || len(calls[0].Arguments[1].Elements) != 1 || calls[0].Arguments[1].Elements[0].Kind != "string" {
		return fmt.Errorf("observed dynamic Function boundary differs")
	}
	ref, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	var units []uint16
	if err = json.Unmarshal(ref, &units); err != nil {
		return err
	}
	actual := calls[0].Arguments[1].Elements[0].Units
	if !reflect.DeepEqual(actual, units) {
		return fmt.Errorf("new Function input differs from historical module")
	}
	body := vm.UTF16String(actual)
	if digest([]byte(body)) != "19fe8f18d919b1b13b1abe5e7c805c00639ef81a54b5e4eba6407a88a1396c38" || calls[0].Source != "function anonymous(\n) {\n"+body+"\n}" {
		return fmt.Errorf("dynamic body/source identity differs")
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(out, "body.units.json"), actual); err != nil {
		return err
	}
	code := "// Exact source-bound input observed in original Function.apply at bootstrap sequence 11213.\npackage vm\n\nconst liveCipherFactoryBody = " + strconv.Quote(body) + "\n"
	if err = os.WriteFile("vm/liveciphermodule_source.go", []byte(code), 0600); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "verification.json"), map[string]any{"new_runtime_input_matches_historical_module": true, "body_sha256": digest([]byte(body)), "body_units": len(actual), "calls_sha256": digest(b), "reference_sha256": digest(ref), "generated_source_sha256": digest([]byte(calls[0].Source)), "limitation": "Exact controlled original Function compiler input and output source identity only; does not establish cipher use, key/IV/message application provenance or header generation."})
}
