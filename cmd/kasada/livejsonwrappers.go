package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

var liveJSONWrapperModes = []string{"parse-simple", "parse-two-args", "parse-invalid", "parse-reviver", "parse-zero", "stringify-simple", "stringify-gap", "stringify-no-args", "stringify-undefined", "stringify-unicode", "stringify-replacer", "stringify-cycle"}

// Actual application entry PCs execute unchanged. Only their captured JSON
// namespace and invocation arguments are declared synthetic unit inputs. This
// neither supplies a browser DOM nor claims application bootstrap completion.
const liveJSONWrapperPostlude = `
var wrapperResults=[],wrapperEvents=[],fixtureThis={tag:"receiver"},nativeJSON=JSON,jsonNamespace={};
for(var method of ["parse","stringify"])(function(method){jsonNamespace[method]=function(){"use strict";wrapperEvents.push({method:method,argc:arguments.length,this_is_input:this===fixtureThis,args:Array.prototype.map.call(arguments,wire)});return Reflect.apply(nativeJSON[method],this,arguments)}})(method);
var wrapperScope={_:globalThis,T:null,R:[0],v:[],O:undefined};wrapperScope.v[466]={JSON:jsonNamespace};
var wrapperFactory=(WRAPPER_FACTORY),wrappers={};
for(var pair of [["parse",155918],["stringify",156060]]){var values=[pair[1],"",0],cursor=0,created;wrapperFactory(I,function(){return values[cursor++]},function(n,value){created=value},function(){return wrapperScope},null,[null,null,h,m,L]);wrappers[pair[0]]=created}
function wrapperDescription(value){if(value===null||typeof value!=="object")return wire(value);var own=[];for(var key of Reflect.ownKeys(value)){var d=Object.getOwnPropertyDescriptor(value,key),p={key:wire(key),enumerable:d.enumerable,configurable:d.configurable};if("value"in d){p.writable=d.writable;p.value=wrapperDescription(d.value)}else p.accessor=true;own.push(p)}return {kind:Array.isArray(value)?"array":"object",own:own}}
for(var mode of WRAPPER_MODES){var method=mode.indexOf("parse-")===0?"parse":"stringify",args=[],value=undefined,wrapperError="",begin=steps.length;wrapperEvents=[];
switch(mode){case "parse-simple":args=['{"a":1}'];break;case "parse-two-args":args=['"text"',undefined];break;case "parse-invalid":args=['{"a":'];break;case "parse-zero":args=['-0'];break;
case "parse-reviver":args=['{"a":2,"b":3}',function(key,value){wrapperEvents.push("reviver:"+key);return key==="a"?value*2:value}];break;
case "stringify-simple":args=[{a:1,b:2}];break;case "stringify-gap":args=[{a:1},null,2];break;case "stringify-no-args":args=[];break;case "stringify-undefined":args=[undefined];break;case "stringify-unicode":args=["😀\ud800"];break;
case "stringify-replacer":args=[{a:1,b:2},function(key,value){wrapperEvents.push("replacer:"+key);return key==="a"?undefined:value}];break;case "stringify-cycle":var cyclic={};cyclic.self=cyclic;args=[cyclic];break;
}
try{value=Reflect.apply(wrappers[method],fixtureThis,args)}catch(failure){wrapperError=errorWire(failure)}
wrapperResults.push({mode:mode,entry:method==="parse"?155918:156060,begin_sequence:begin,end_sequence:steps.length,events:wrapperEvents,result:wrapperDescription(value),error:wrapperError});
}
`

func liveJSONWrapperProbes(input, reference, trace, out string) error {
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	ref, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	dir := filepath.Dir(trace)
	mb, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return err
	}
	var manifest struct {
		SourceSHA    string `json:"source_sha256"`
		ReferenceSHA string `json:"reference_sha256"`
		TracedSHA    string `json:"traced_script_sha256"`
	}
	if err = json.Unmarshal(mb, &manifest); err != nil {
		return err
	}
	if digest(source) != manifest.SourceSHA || digest(ref) != manifest.ReferenceSHA {
		return fmt.Errorf("JSON wrapper source/reference identity mismatch")
	}
	var original struct {
		Handlers []struct {
			Opcode int
			Source string
		}
	}
	if err = json.Unmarshal(ref, &original); err != nil {
		return err
	}
	factory := ""
	for _, h := range original.Handlers {
		if h.Opcode == 82 {
			if _, ok := vm.CompileLiveClosure(h.Source); !ok {
				return fmt.Errorf("JSON wrapper closure factory does not compile")
			}
			factory = h.Source
		}
	}
	if factory == "" {
		return fmt.Errorf("original base closure factory absent")
	}
	b, err := os.ReadFile(filepath.Join(dir, "original-bootstrap-traced.js"))
	if err != nil {
		return err
	}
	if digest(b) != manifest.TracedSHA {
		return fmt.Errorf("JSON wrapper bootstrap harness identity mismatch")
	}
	script := string(b)
	modes, _ := json.Marshal(liveJSONWrapperModes)
	post := strings.NewReplacer("WRAPPER_FACTORY", factory, "WRAPPER_MODES", string(modes)).Replace(liveJSONWrapperPostlude)
	for _, r := range [][2]string{{"function registers(frame){", post + "\nfunction registers(frame){"}, {"return {host_events:hostEvents,name:data.name,error:error,", "return {wrapper_results:wrapperResults,host_events:hostEvents,name:data.name,error:error,"}} {
		if strings.Count(script, r[0]) != 1 {
			return fmt.Errorf("JSON wrapper instrumentation anchor mismatch")
		}
		script = strings.Replace(script, r[0], r[1], 1)
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	path := filepath.Join(out, "original-json-wrappers.js")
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
	data, err := exec.CommandContext(ctx, "node", path).Output()
	if err != nil {
		if failure, ok := err.(*exec.ExitError); ok {
			_ = os.WriteFile(filepath.Join(out, "node-failed.log"), failure.Stderr, 0600)
		}
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "node-traced.json"), data, 0600); err != nil {
		return err
	}
	goja, err := runGojaReference(script)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "goja-traced.json"), goja, 0600); err != nil {
		return err
	}
	oracle, err := os.ReadFile(trace)
	if err != nil {
		return err
	}
	var before, after struct{ Results []map[string]any }
	if err = json.Unmarshal(oracle, &before); err != nil {
		return err
	}
	if err = json.Unmarshal(data, &after); err != nil {
		return err
	}
	if len(before.Results) != 1 || len(after.Results) != 1 {
		return fmt.Errorf("JSON wrapper report count mismatch")
	}
	oldSteps, newSteps := before.Results[0]["steps"].([]any), after.Results[0]["steps"].([]any)
	if len(newSteps) < len(oldSteps) || !reflect.DeepEqual(oldSteps, newSteps[:len(oldSteps)]) {
		return fmt.Errorf("JSON wrapper extension changed bootstrap trace prefix")
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{"source_sha256": digest(source), "reference_sha256": digest(ref), "input_harness_sha256": manifest.TracedSHA, "script_sha256": digest([]byte(script)), "factory_sha256": digest([]byte(factory)), "cases": len(liveJSONWrapperModes), "original_bootstrap_prefix_unchanged": true, "bootstrap_steps": len(oldSteps), "total_steps": len(newSteps), "command": []string{"node", path}, "limitation": "Original bootstrap reaches the declared failing DOM dependency, then a new original factory creates the two actual JSON VM wrapper entries with a declared native JSON namespace. Fresh synthetic invocation inputs; no captured fingerprint/payload replay. Not DOM, clean-iframe realm, complete application or header generation."})
}

func runLiveJSONWrapperCases(r *vm.LiveCoreRealm, kernel *vm.LiveKernel, host vm.LiveHandlerIO, state *vm.LiveControlState, factorySource string, steps *[]*vm.LiveKernelStep, wire func(vm.LiveValue) map[string]any) ([]any, error) {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	number := func(n float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(n)) }
	undef := vm.LivePrimitive(vm.Undefined())
	null := vm.LivePrimitive(vm.Null())
	object := func() (*vm.LiveOrdinaryObject, error) {
		return vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	}
	fixtureThis, err := object()
	if err != nil {
		return nil, err
	}
	if err = fixtureThis.Set(str("tag"), str("receiver")); err != nil {
		return nil, err
	}
	namespace, err := object()
	if err != nil {
		return nil, err
	}
	var currentEvents *[]any
	for _, method := range []string{"parse", "stringify"} {
		name := method
		target, err := r.JSON.Get(str(name))
		if err != nil {
			return nil, err
		}
		f, err := r.NativeFunction(name, 0, false, func(receiver vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
			values := []any{}
			for _, v := range args {
				values = append(values, wire(v))
			}
			*currentEvents = append(*currentEvents, map[string]any{"method": name, "argc": len(args), "this_is_input": receiver.Object == fixtureThis, "args": values})
			return target.Object.(vm.LiveCallable).Call(receiver, args)
		})
		if err != nil {
			return nil, err
		}
		if err = namespace.Set(str(name), vm.LiveValue{Object: f}); err != nil {
			return nil, err
		}
	}
	window, err := object()
	if err != nil {
		return nil, err
	}
	if err = window.Set(str("JSON"), vm.LiveValue{Object: namespace}); err != nil {
		return nil, err
	}
	slots, err := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
	if err != nil {
		return nil, err
	}
	if err = slots.Set(str("466"), vm.LiveValue{Object: window}); err != nil {
		return nil, err
	}
	captured := &vm.LiveScope{This: vm.LiveValue{Object: r.Global}, Callee: null, Caller: &vm.LiveControlFrame{PC: number(0)}, Slots: slots}
	factory, ok := vm.CompileLiveHandler(factorySource)
	if !ok {
		return nil, fmt.Errorf("Go JSON wrapper factory unsupported")
	}
	wrappers := map[string]vm.LiveValue{}
	for _, entry := range []struct {
		name string
		pc   float64
	}{{"parse", 155918}, {"stringify", 156060}} {
		h := host
		runtime := *host.Closures
		runtime.Run = kernel.Run
		h.Closures = &runtime
		h.Scope = func() (*vm.LiveScope, error) { return captured, nil }
		input := []vm.LiveValue{number(entry.pc), str(""), number(0)}
		cursor := 0
		h.Read = func(string) (vm.LiveValue, error) {
			if cursor >= len(input) {
				return vm.LiveValue{}, fmt.Errorf("JSON wrapper factory reader underflow")
			}
			v := input[cursor]
			cursor++
			return v, nil
		}
		var value vm.LiveValue
		h.Store = func(v vm.LiveValue) error { value = v; return nil }
		if _, err = factory.Execute(h, state, [4]vm.LiveValue{}); err != nil {
			return nil, err
		}
		wrappers[entry.name] = value
	}
	var describe func(vm.LiveValue) (any, error)
	describe = func(v vm.LiveValue) (any, error) {
		if v.Object == nil {
			return wire(v), nil
		}
		if _, callable := v.Object.(vm.LiveCallable); callable {
			return wire(v), nil
		}
		keys, err := v.Object.(vm.LiveOrdinaryEnumerable).OrdinaryOwnKeys()
		if err != nil {
			return nil, err
		}
		own := []any{}
		for _, key := range keys {
			d, present, err := v.Object.(vm.LiveOwnPropertyObject).OwnProperty(key)
			if err != nil || !present {
				return nil, fmt.Errorf("JSON wrapper result descriptor missing")
			}
			p := map[string]any{"key": wire(key), "enumerable": d.Enumerable, "configurable": d.Configurable}
			if d.Accessor {
				p["accessor"] = true
			} else {
				p["writable"] = d.Writable
				p["value"], err = describe(d.Value)
				if err != nil {
					return nil, err
				}
			}
			own = append(own, p)
		}
		kind := "object"
		if _, array := v.Object.(*vm.LiveArray); array {
			kind = "array"
		}
		return map[string]any{"kind": kind, "own": own}, nil
	}
	results := []any{}
	for _, mode := range liveJSONWrapperModes {
		events := []any{}
		currentEvents = &events
		args := []vm.LiveValue{}
		method := "stringify"
		entry := 156060
		if strings.HasPrefix(mode, "parse-") {
			method = "parse"
			entry = 155918
		}
		makeObject := func(two bool) (vm.LiveValue, error) {
			o, err := object()
			if err != nil {
				return vm.LiveValue{}, err
			}
			if err = o.Set(str("a"), number(1)); err != nil {
				return vm.LiveValue{}, err
			}
			if two {
				if err = o.Set(str("b"), number(2)); err != nil {
					return vm.LiveValue{}, err
				}
			}
			return vm.LiveValue{Object: o}, nil
		}
		switch mode {
		case "parse-simple":
			args = []vm.LiveValue{str(`{"a":1}`)}
		case "parse-two-args":
			args = []vm.LiveValue{str(`"text"`), undef}
		case "parse-invalid":
			args = []vm.LiveValue{str(`{"a":`)}
		case "parse-zero":
			args = []vm.LiveValue{str("-0")}
		case "parse-reviver":
			reviver, err := r.NativeFunction("", 2, false, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
				key := a[0].Primitive.Str
				events = append(events, "reviver:"+key)
				if key == "a" {
					return number(a[1].Primitive.Num * 2), nil
				}
				return a[1], nil
			})
			if err != nil {
				return nil, err
			}
			args = []vm.LiveValue{str(`{"a":2,"b":3}`), {Object: reviver}}
		case "stringify-simple":
			o, err := makeObject(true)
			if err != nil {
				return nil, err
			}
			args = []vm.LiveValue{o}
		case "stringify-gap":
			o, err := makeObject(false)
			if err != nil {
				return nil, err
			}
			args = []vm.LiveValue{o, null, number(2)}
		case "stringify-no-args":
		case "stringify-undefined":
			args = []vm.LiveValue{undef}
		case "stringify-unicode":
			args = []vm.LiveValue{str(vm.UTF16String([]uint16{0xd83d, 0xde00, 0xd800}))}
		case "stringify-replacer":
			o, err := makeObject(true)
			if err != nil {
				return nil, err
			}
			replacer, err := r.NativeFunction("", 2, false, func(_ vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
				key := a[0].Primitive.Str
				events = append(events, "replacer:"+key)
				if key == "a" {
					return undef, nil
				}
				return a[1], nil
			})
			if err != nil {
				return nil, err
			}
			args = []vm.LiveValue{o, {Object: replacer}}
		case "stringify-cycle":
			o, err := object()
			if err != nil {
				return nil, err
			}
			if err = o.Set(str("self"), vm.LiveValue{Object: o}); err != nil {
				return nil, err
			}
			args = []vm.LiveValue{{Object: o}}
		}
		begin := len(*steps)
		value, callErr := wrappers[method].Object.(vm.LiveCallable).Call(vm.LiveValue{Object: fixtureThis}, args)
		errorText := ""
		if callErr != nil {
			value = undef
			var thrown *vm.LiveThrown
			if !errors.As(callErr, &thrown) {
				errorText = "go-error:" + callErr.Error()
			} else if _, ok := thrown.Value.Object.(*vm.LiveErrorObject); ok {
				name, err := thrown.Value.Object.Get(str("name"))
				if err != nil {
					return nil, err
				}
				errorText = "error:" + name.Primitive.Str
			} else {
				errorText = "throw:" + thrown.Value.Primitive.Source()
			}
		}
		result, err := describe(value)
		if err != nil {
			return nil, err
		}
		results = append(results, map[string]any{"mode": mode, "entry": entry, "begin_sequence": begin, "end_sequence": len(*steps), "events": events, "result": result, "error": errorText})
	}
	return results, nil
}
