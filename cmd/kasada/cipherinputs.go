package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// This optional experiment forwards only Gets made by the exact recovered
// cipher function. It neither pre-enumerates arrays nor coerces byte values.
// Reflect.get uses the original object as receiver, including for typed arrays.
const liveCipherInputsPrelude = `
__live.cipherInputs=[];__live.cipherTargets=new WeakMap();
function __liveCipherArgument(target,event,p,value){if(!event||!__live.cipherSource||(p!=="0"&&p!=="1"&&p!=="2"))return value;var match=__live.cipherTargets.get(target);if(match===undefined){match=__nativeReflectApply(__liveNativeToString,target,[])===__live.cipherSource;__live.cipherTargets.set(target,match)}if(!match||value===null||(typeof value!=="object"&&typeof value!=="function"))return value;var observation={call_id:event.id,argument:Number(p),object:__liveSnapshot(value),reads:[]};__live.cipherInputs.push(observation);return new __nativeProxy(value,{get:function(t,k){var result=__nativeReflectGet(t,k,t);observation.reads.push({key:typeof k==="string"?k:null,value:__liveSnapshot(result)});return result}})}
`

func cipherInputsNativePrelude() (string, error) {
	derived := liveNativePrelude
	for _, pair := range [][2]string{
		{`else forward=__liveForwardArgs(args,event,"argument_reads")`, `else forward=__liveForwardArgs(args,event,"argument_reads",function(p,value){return __liveCipherArgument(target,event,p,value)})`},
		{`return __liveForwardArgs(value,event,"effective_argument_reads")`, `return __liveForwardArgs(value,event,"effective_argument_reads",function(q,x){return __liveCipherArgument(receiver,event,q,x)})`},
		{`var result=__nativeReflectApply(target,undefined,args);`, `var forwarded=args;if(event){forwarded=[];for(var j=0;j<args.length;j++)forwarded.push(__liveCipherArgument(target,event,String(j),args[j]))}var result=__nativeReflectApply(target,undefined,forwarded);`},
	} {
		if strings.Count(derived, pair[0]) != 1 {
			return "", fmt.Errorf("cipher-input native boundary is not unique")
		}
		derived = strings.Replace(derived, pair[0], pair[1], 1)
	}
	return derived, nil
}

func cipherInputsPrelude(sourcePath string) (string, error) {
	b, err := os.ReadFile(sourcePath)
	if err != nil {
		return "", err
	}
	var units []uint16
	if err := json.Unmarshal(b, &units); err != nil {
		return "", err
	}
	if len(units) == 0 {
		return "", fmt.Errorf("empty original cipher source")
	}
	encoded, err := json.Marshal(string(utf16.Decode(units)))
	if err != nil {
		return "", err
	}
	return liveCipherInputsPrelude + "\n__live.cipherSource=" + string(encoded) + ";\n", nil
}

func cipherInputProbes(modulePath, out string) error {
	b, err := os.ReadFile(modulePath)
	if err != nil {
		return err
	}
	var units []uint16
	if err := json.Unmarshal(b, &units); err != nil {
		return err
	}
	encoded, _ := json.Marshal(units)
	native, err := cipherInputsNativePrelude()
	if err != nil {
		return err
	}
	script := liveTracePrelude + liveValuesPrelude + native + liveCipherInputsPrelude
	script += fmt.Sprintf(`
var units=%s,source="";for(var c of units)source+=String.fromCharCode(c);var encrypt=((new Function(source))()())[0];__live.cipherSource=Function.prototype.toString.call(encrypt);__live.stack.push({sequence:0,pc:0,frame_id:1});
function run(derived,kind,mode){var log=[],sentinel={},key=new Array(16).fill(0),iv=new Array(8).fill(0),message=[3,20,37,54,71,88,105,122,139];
function getter(a,index,name){var v=a[index];Object.defineProperty(a,String(index),{get:function(){log.push(name+":"+(this===a));return v}})}
if(kind==="getters"){getter(key,0,"key");getter(iv,0,"iv");getter(message,0,"message")}
if(kind==="coercion"){message[0]={valueOf:function(){log.push("coerce-zero");return 3}};getter(message,1,"get-one")}
if(kind==="mutation"){Object.defineProperty(message,"0",{get:function(){log.push("mutate");message[1]=99;return 3}});getter(message,1,"get-mutated")}
if(kind==="throws"){Object.defineProperty(message,"0",{get:function(){log.push("throw");throw sentinel}})}
if(kind==="proxy"){var original=message;message=new Proxy(original,{get:function(t,p,r){log.push("proxy:"+String(p)+":"+(r===message));return Reflect.get(t,p,r)}})}
if(kind==="typed"){key=new Uint8Array(key);iv=new Uint8Array(iv);message=new Uint8Array(message)}
try{var args=[key,iv,message],result;if(mode==="direct")result=derived?__liveDirect(encrypt,args):encrypt(key,iv,message);else if(mode==="nested")result=derived?__liveApply(Function.prototype.apply,encrypt,[undefined,args]):Function.prototype.apply.apply(encrypt,[undefined,args]);else result=derived?__liveApply(encrypt,undefined,args):encrypt.apply(undefined,args);return {result:result,log:log}}catch(error){return {thrown:error===sentinel,log:log}}}
var cases=[];for(var mode of ["apply","direct","nested"])for(var kind of ["plain","getters","coercion","mutation","throws","proxy","typed"]){var original=run(false,kind,mode),derived=run(true,kind,mode);cases.push({kind:mode+":"+kind,original:original,derived:derived,matches:JSON.stringify(original)===JSON.stringify(derived)})}console.log(JSON.stringify({cases:cases}));
`, encoded)
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	path := filepath.Join(out, "cipher-input-probes.js")
	if err := os.WriteFile(path, []byte(script), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := exec.CommandContext(ctx, "node", path).Output()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "original-comparison.json"), result, 0600); err != nil {
		return err
	}
	var report struct {
		Cases []struct {
			Kind    string
			Matches bool
		}
	}
	if err := json.Unmarshal(result, &report); err != nil {
		return err
	}
	if len(report.Cases) != 21 {
		return fmt.Errorf("incomplete cipher-input effect report")
	}
	for _, c := range report.Cases {
		if !c.Matches {
			return fmt.Errorf("cipher-input hook changed effects: %s", c.Kind)
		}
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{"cases": 21, "mismatches": 0, "original_module_units_sha256": digest(b), "script_sha256": digest([]byte(script)), "result_sha256": digest(result), "scope": "paired exact original cipher versus argument Get forwarding; focused effect cases only"})
}

func verifyCipherInputs(directory, sourcePath, verifiedPath, out string) error {
	b, err := os.ReadFile(sourcePath)
	if err != nil {
		return err
	}
	var expected []uint16
	if err := json.Unmarshal(b, &expected); err != nil {
		return err
	}
	paths, err := filepath.Glob(filepath.Join(directory, "chunks", "checkpoint-*.json"))
	if err != nil {
		return err
	}
	if len(paths) == 0 {
		return fmt.Errorf("no cipher-input chunks")
	}
	sort.Strings(paths)
	validatedChunks := map[string]string{}
	if verifiedPath != "" {
		check, err := os.ReadFile(filepath.Join(verifiedPath, "chunk-verification.json"))
		if err != nil {
			return err
		}
		var validation struct {
			Issues    []string
			Missing   [][2]int `json:"missing_sequence_ranges_inclusive"`
			Inflight  int      `json:"unrecorded_or_inflight_steps"`
			Truncated bool     `json:"truncated_reported"`
			Chunks    []struct{ File, SHA256 string }
		}
		if err := json.Unmarshal(check, &validation); err != nil {
			return err
		}
		if len(validation.Issues) != 0 || len(validation.Missing) != 0 || validation.Inflight != 0 || validation.Truncated || len(validation.Chunks) != len(paths) {
			return fmt.Errorf("full VM trace validation is incomplete")
		}
		for _, chunk := range validation.Chunks {
			validatedChunks[chunk.File] = chunk.SHA256
		}
	}
	type observation struct {
		CallID   int `json:"call_id"`
		Argument int
		Object   *vm.LiveObservedValue
		Reads    []nativeArgument
	}
	inputs := map[int]map[int]observation{}
	targets := map[int]int{}
	functions := map[int]int{}
	var sources [][]uint16
	var stringsPool [][]uint16
	keyJSON, prefixObject, prefixSequence := -1, 0, -1
	dataInputs, dataReturns := map[int]int{}, map[int]int{}
	type jsonInput struct{ CallID, StringID, FrameID, CallPC int }
	jsonInputs := map[int][]jsonInput{}
	vmJSONArguments, vmJSONResults := map[int]int{}, map[int]int{}
	jsonStrings := map[string][]int{}
	stringBase := 0
	for i, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if verifiedPath != "" && validatedChunks[filepath.Base(path)] != digest(data) {
			return fmt.Errorf("cipher input chunk differs from full VM validation")
		}
		var chunk struct {
			Index      int                  `json:"chunk_index"`
			Inputs     []observation        `json:"cipher_inputs"`
			Calls      []observedNativeCall `json:"native_calls"`
			SourceBase int                  `json:"function_source_base"`
			Sources    [][]uint16           `json:"function_sources"`
			Functions  []struct {
				ID       int
				SourceID int `json:"source_id"`
			}
			StringBase int `json:"string_base"`
			Strings    [][]uint16
			Steps      []vm.LiveTraceStep
			Frames     []struct {
				ID        int
				Entry     int `json:"entry_pc"`
				Registers []struct {
					Register int
					Value    *vm.LiveObservedValue
				} `json:"initial_registers"`
			}
		}
		if err := json.Unmarshal(data, &chunk); err != nil {
			return err
		}
		if chunk.Index != i+1 || chunk.SourceBase != len(sources) || chunk.StringBase != stringBase {
			return fmt.Errorf("cipher-input chunk/pool discontinuity")
		}
		sources = append(sources, chunk.Sources...)
		stringsPool = append(stringsPool, chunk.Strings...)
		for _, frame := range chunk.Frames {
			if frame.Entry == 114396 {
				for _, register := range frame.Registers {
					if register.Register == 4 && register.Value != nil && register.Value.Type == "object" {
						dataInputs[frame.ID] = register.Value.ID
					}
				}
			}
			if frame.Entry != 172816 {
				continue
			}
			for _, register := range frame.Registers {
				if register.Register == 4 && register.Value != nil && register.Value.Type == "string" {
					if keyJSON != -1 {
						return fmt.Errorf("multiple data-factory JSON inputs")
					}
					keyJSON = register.Value.ID
				}
			}
		}
		for _, step := range chunk.Steps {
			if step.PC == 172936 && len(step.Reads) == 3 && step.Reads[2].Observed != nil && step.Reads[2].Observed.Type == "string" {
				vmJSONArguments[step.FrameID] = step.Reads[2].Observed.ID
			}
			if step.PC == 172944 && len(step.Reads) == 2 && step.Reads[0].Observed != nil && step.Reads[0].Observed.Type == "object" {
				vmJSONResults[step.FrameID] = step.Reads[0].Observed.ID
			}
			if step.PC == 115648 && len(step.Reads) == 1 && step.Reads[0].Observed != nil && step.Reads[0].Observed.Type == "string" {
				dataReturns[step.FrameID] = step.Reads[0].Observed.ID
			}
			if step.PC == 173055 && len(step.Reads) >= 2 && step.Reads[1].Observed != nil && step.Reads[1].Observed.Type == "object" {
				if prefixObject != 0 {
					return fmt.Errorf("multiple outer-prefix slot reads")
				}
				prefixObject, prefixSequence = step.Reads[1].Observed.ID, step.Sequence
			}
		}
		for _, f := range chunk.Functions {
			functions[f.ID] = f.SourceID
		}
		for j, units := range chunk.Strings {
			if len(units) < 2 || (units[0] != '[' && units[0] != '{') {
				continue
			}
			text := []byte(string(utf16.Decode(units)))
			if json.Valid(text) {
				hash := digest(text)
				jsonStrings[hash] = append(jsonStrings[hash], stringBase+j)
			}
		}
		stringBase += len(chunk.Strings)
		for _, observed := range chunk.Inputs {
			if observed.CallID <= 0 || observed.Argument < 0 || observed.Argument > 2 {
				return fmt.Errorf("invalid cipher argument identity")
			}
			if inputs[observed.CallID] == nil {
				inputs[observed.CallID] = map[int]observation{}
			}
			if _, exists := inputs[observed.CallID][observed.Argument]; exists {
				return fmt.Errorf("repeated cipher argument observation")
			}
			inputs[observed.CallID][observed.Argument] = observed
		}
		for _, call := range chunk.Calls {
			if call.Result != nil && call.Result.Type == "object" {
				reads := call.ArgumentReads
				if call.EffectiveArguments != nil {
					reads = call.EffectiveArguments
				}
				for _, read := range reads {
					if read.Key != nil && *read.Key == "0" && read.Value != nil && read.Value.Type == "string" {
						jsonInputs[call.Result.ID] = append(jsonInputs[call.Result.ID], jsonInput{CallID: call.ID, StringID: read.Value.ID})
					}
				}
			}
			target := call.Target
			if call.EffectiveTarget != nil {
				target = call.EffectiveTarget
			}
			if target != nil && target.Type == "function" {
				targets[call.ID] = target.ID
			}
		}
	}
	for frameID, stringID := range vmJSONArguments {
		if objectID, ok := vmJSONResults[frameID]; ok {
			jsonInputs[objectID] = append(jsonInputs[objectID], jsonInput{StringID: stringID, FrameID: frameID, CallPC: 172940})
		}
	}
	body, err := os.ReadFile(filepath.Join(directory, "tl-request-body.bin"))
	if err != nil {
		return err
	}
	if len(inputs) != 1 {
		return fmt.Errorf("expected one observed payload cipher call, got %d", len(inputs))
	}
	results := []map[string]any{}
	for callID, arguments := range inputs {
		if len(arguments) != 3 {
			return fmt.Errorf("incomplete cipher inputs")
		}
		target, ok := targets[callID]
		if !ok {
			return fmt.Errorf("cipher call target is missing")
		}
		source, ok := functions[target]
		if !ok || source < 0 || source >= len(sources) {
			return fmt.Errorf("cipher target source is missing")
		}
		if !bytes.Equal([]byte(string(utf16.Decode(sources[source]))), []byte(string(utf16.Decode(expected)))) {
			return fmt.Errorf("cipher target differs from original function")
		}
		var data [3][]byte
		for argument := range data {
			observation := arguments[argument]
			length := -1
			values := map[int]byte{}
			undefined := []int{}
			for _, read := range observation.Reads {
				if read.Key == nil || read.Value == nil {
					return fmt.Errorf("missing cipher input read")
				}
				v := read.Value
				var number float64
				if v.Type == "number" {
					if len(v.Value) == 0 || string(v.Value) == "null" {
						return fmt.Errorf("missing numeric cipher input")
					}
					if err := json.Unmarshal(v.Value, &number); err != nil {
						return err
					}
				}
				if *read.Key == "length" {
					if v.Type != "number" || v.Special != "" || number < 0 || number > 1<<24 || math.Trunc(number) != number {
						return fmt.Errorf("unsupported cipher input length")
					}
					if length != -1 && length != int(number) {
						return fmt.Errorf("mutable cipher input length")
					}
					length = int(number)
					continue
				}
				index, err := strconv.Atoi(*read.Key)
				if err != nil || index < 0 || strconv.Itoa(index) != *read.Key {
					return fmt.Errorf("unsupported cipher input property")
				}
				if v.Type == "undefined" {
					undefined = append(undefined, index)
					continue
				}
				if v.Type != "number" || v.Special != "" || number < 0 || number > 255 || math.Trunc(number) != number {
					return fmt.Errorf("cipher input is not a primitive byte")
				}
				value := byte(number)
				if previous, ok := values[index]; ok && previous != value {
					return fmt.Errorf("mutable cipher input byte")
				}
				values[index] = value
			}
			if length < 0 || len(values) != length {
				return fmt.Errorf("incomplete cipher byte reads")
			}
			for _, index := range undefined {
				if argument != 2 || index < length || index >= ((length+7)/8)*8 {
					return fmt.Errorf("unexpected undefined cipher byte")
				}
			}
			data[argument] = make([]byte, length)
			for index, value := range values {
				if index >= length {
					return fmt.Errorf("cipher byte outside observed length")
				}
				data[argument][index] = value
			}
		}
		cipher, err := vm.EncryptLivePayload(data[0], data[1], data[2])
		if err != nil {
			return err
		}
		if !bytes.HasSuffix(body, cipher) {
			return fmt.Errorf("Go cipher output differs from captured payload suffix")
		}
		if !json.Valid(data[2]) || len(jsonStrings[digest(data[2])]) == 0 {
			return fmt.Errorf("cipher plaintext lacks an identical captured JSON string")
		}
		iv, message, err := vm.DecryptLivePayload(data[0], cipher)
		if err != nil || !bytes.Equal(iv, data[1]) || !bytes.Equal(message, data[2]) {
			return fmt.Errorf("payload inverse mismatch")
		}
		result := map[string]any{"call_id": callID, "target_object_id": target, "key_bytes": len(data[0]), "iv_bytes": len(data[1]), "message_bytes": len(data[2]), "message_sha256": digest(data[2]), "json_string_ids": jsonStrings[digest(data[2])], "cipher_bytes": len(cipher), "cipher_sha256": digest(cipher), "body_bytes": len(body), "body_sha256": digest(body), "outer_prefix_bytes": len(body) - len(cipher), "cipher_matches_body_suffix": true, "derived_inverse_matches": true}
		if verifiedPath != "" {
			if keyJSON < 0 || keyJSON >= len(stringsPool) || prefixObject <= 0 {
				return fmt.Errorf("prefix input provenance missing")
			}
			var material []byte
			if err := json.Unmarshal([]byte(string(utf16.Decode(stringsPool[keyJSON]))), &material); err != nil {
				return fmt.Errorf("data-factory JSON is not a byte array: %w", err)
			}
			if len(material) < 24 || !bytes.Equal(material[:16], data[0]) {
				return fmt.Errorf("data-factory key slice does not match original cipher input")
			}
			matches := []map[string]any{}
			diagnostics := []map[string]any{}
			for frameID, returned := range dataReturns {
				if returned != keyJSON {
					continue
				}
				inputObject, ok := dataInputs[frameID]
				if !ok {
					return fmt.Errorf("data-factory caller input missing")
				}
				diagnostics = append(diagnostics, map[string]any{"frame_id": frameID, "input_object_id": inputObject, "native_string_candidates": len(jsonInputs[inputObject])})
				for _, candidate := range jsonInputs[inputObject] {
					if candidate.StringID < 0 || candidate.StringID >= len(stringsPool) {
						return fmt.Errorf("data-factory input string missing")
					}
					var encoded []float64
					if err := json.Unmarshal([]byte(string(utf16.Decode(stringsPool[candidate.StringID]))), &encoded); err != nil {
						diagnostics = append(diagnostics, map[string]any{"string_id": candidate.StringID, "numeric_array": false})
						continue
					}
					if len(encoded) == 0 || encoded[0] != 2 {
						diagnostics = append(diagnostics, map[string]any{"string_id": candidate.StringID, "numeric_array": true, "inputs": len(encoded), "tag_is_two": false})
						continue
					}
					decoded := vm.DecodeLiveDataType2(encoded[1:])
					if !slices.Equal(decoded, stringsPool[keyJSON]) {
						return fmt.Errorf("Go data decoder differs from original material text")
					}
					if err := json.Unmarshal([]byte(string(utf16.Decode(decoded))), &material); err != nil {
						return err
					}
					matches = append(matches, map[string]any{"frame_id": frameID, "input_object_id": inputObject, "native_json_call_id": candidate.CallID, "transport_frame_id": candidate.FrameID, "vm_json_call_pc": candidate.CallPC, "encoded_json_string_id": candidate.StringID, "numeric_inputs": len(encoded), "go_matches_original_utf16": true})
				}
			}
			if len(matches) != 1 {
				if err := os.MkdirAll(out, 0700); err != nil {
					return err
				}
				_ = writeJSON(filepath.Join(out, "provenance-failure.json"), map[string]any{"key_json_id": keyJSON, "data_factory_returns": dataReturns, "data_factory_input_frames": dataInputs, "diagnostics": diagnostics})
				return fmt.Errorf("expected one exact data-factory input provenance match, got %d", len(matches))
			}
			result["data_factory_provenance"] = matches
			if len(material) < 24 {
				return fmt.Errorf("decoded data material is too short")
			}
			cipher, err = vm.EncryptLivePayload(material[:16], data[1], data[2])
			if err != nil {
				return err
			}
			tag, err := observedPrefix(verifiedPath, prefixObject, prefixSequence)
			if err != nil {
				return err
			}
			prefix := append(append([]byte{}, tag...), material[len(material)-8:]...)
			assembled := append(prefix, cipher...)
			if !bytes.Equal(assembled, body) {
				return fmt.Errorf("reconstructed full payload differs from captured body")
			}
			result["data_factory_json_string_id"] = keyJSON
			result["key_matches_json_first_16_bytes"] = true
			result["outer_identifier_matches_json_last_8_bytes"] = true
			result["outer_tag_object_id"] = prefixObject
			result["outer_tag_bytes"] = len(tag)
			result["full_body_matches"] = true
			result["full_body_uses_go_decoded_key"] = true
		}
		results = append(results, result)
	}
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "verification.json"), map[string]any{"calls": results, "scope": "controlled loopback replay; exact original cipher target; primitive reads only; full reconstruction applies only where full_body_matches is true; other data-decoder branches, configuration origin, fingerprint generation and server acceptance remain unproved"})
}

func observedPrefix(directory string, objectID, before int) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(directory, "observed-properties.json"))
	if err != nil {
		return nil, err
	}
	var events []struct {
		Sequence       int
		Operation, Key string
		Owner          json.RawMessage
		Result, Length *vm.LiveObservedValue
	}
	if err := json.Unmarshal(b, &events); err != nil {
		return nil, err
	}
	length := -1
	values := map[int]byte{}
	for _, event := range events {
		if event.Sequence >= before {
			continue
		}
		if event.Operation == "array" && event.Result != nil && event.Result.ID == objectID && event.Length != nil {
			if err := json.Unmarshal(event.Length.Value, &length); err != nil {
				return nil, err
			}
		}
		if event.Operation != "set" {
			continue
		}
		var owner vm.LiveObservedValue
		if err := json.Unmarshal(event.Owner, &owner); err != nil {
			return nil, err
		}
		if owner.ID != objectID {
			continue
		}
		index, err := strconv.Atoi(event.Key)
		if err != nil || index < 0 || strconv.Itoa(index) != event.Key || event.Result == nil || event.Result.Type != "number" || event.Result.Special != "" {
			return nil, fmt.Errorf("unsupported outer-prefix write")
		}
		var value byte
		if err := json.Unmarshal(event.Result.Value, &value); err != nil {
			return nil, err
		}
		values[index] = value
	}
	if length != 2 || len(values) != 2 {
		return nil, fmt.Errorf("outer tag is not two fully observed bytes")
	}
	result := make([]byte, length)
	for index, value := range values {
		if index >= length {
			return nil, fmt.Errorf("outer-tag index outside length")
		}
		result[index] = value
	}
	return result, nil
}
