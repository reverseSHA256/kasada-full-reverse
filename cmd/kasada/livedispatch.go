package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/dop251/goja/parser"
	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// This scanner is restricted to the pinned minified decoder/Proxy expressions:
// they have quoted strings, but no regex/template/comment lexical ambiguity.
// The resulting expression is independently parsed before reference execution.
func originalBalancedExpression(source string, start int, open, close byte) (string, error) {
	depth := 0
	for at := start; at < len(source); at++ {
		switch source[at] {
		case '\'', '"':
			q := source[at]
			for at++; at < len(source) && source[at] != q; at++ {
				if source[at] == '\\' {
					at++
				}
			}
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return source[start : at+1], nil
			}
		}
	}
	return "", fmt.Errorf("unbalanced original expression")
}

func originalDispatchModule(source string) (string, []string, error) {
	const decoder = "d=function(r,u,a)"
	start := strings.Index(source, decoder)
	if start < 0 || strings.Count(source, decoder) != 1 {
		return "", nil, fmt.Errorf("unsupported original radix helper")
	}
	open := strings.IndexByte(source[start:], '{') + start
	body, err := originalBalancedExpression(source, open, '{', '}')
	if err != nil {
		return "", nil, err
	}
	function := "function(r,u,a)" + body
	const proxy = "u=new Proxy("
	start = strings.Index(source, proxy)
	if start < 0 || strings.Count(source, proxy) != 1 {
		return "", nil, fmt.Errorf("unsupported original Proxy identity")
	}
	open = start + len(proxy) - 1
	arguments, err := originalBalancedExpression(source, open, '(', ')')
	if err != nil {
		return "", nil, err
	}
	expression := "new Proxy" + arguments
	pattern := regexp.MustCompile(`^new Proxy\(("[^"\r\n]+")\.split\("([^"\r\n]+)"\),`)
	match := pattern.FindStringSubmatch(expression)
	if match == nil {
		return "", nil, fmt.Errorf("original encrypted handler array absent")
	}
	var pool string
	if err = json.Unmarshal([]byte(match[1]), &pool); err != nil {
		return "", nil, err
	}
	encoded := strings.Split(pool, match[2])
	if len(encoded) != 190 {
		return "", nil, fmt.Errorf("unexpected original encrypted pool size")
	}
	module := "exports.create=function(t,c){var v=\"undefined\",d=(" + function + ");return " + expression + ";};\n"
	if _, err = parser.ParseFile(nil, "original-dispatch-module.js", module, 0); err != nil {
		return "", nil, err
	}
	return module, encoded, nil
}

const liveDispatchHarness = `
var exports={};MODULE
(function(){var program=PROGRAM,originalWords=ORIGINAL_WORDS,encoded=ENCODED,delayed=DELAYED,results=[];
function run(mode){var events=[],proxy=exports.create(program,originalWords),mapping,result=null,error="";
function describe(value){if(value===mapping)return {kind:"mapping",length:value.length};if(typeof value==="function")return {kind:"function",source:Function.prototype.toString.call(value)};return {kind:typeof value}}
try{
if(mode==="prefix-replaced")proxy[189]=encoded[0];
mapping=proxy[Infinity];
if(mode!=="uninitialized")proxy[NaN](147);
var key=0;
switch(mode){
case "numeric-1":key=1;break;case "string-empty":key="";break;case "numeric-string":key="1";break;case "hex-string":key="0x1";break;
case "fraction":key=1.5;break;case "out-of-range":key=189;break;case "negative":key=-1;break;
case "infinity":key=Infinity;break;case "negative-infinity":key=-Infinity;break;case "undefined":key=undefined;break;
case "foo":key="foo";break;case "null":key=null;break;case "true":key=true;break;case "nan":key=NaN;break;case "symbol":key=Symbol("key");break;
case "object-key":key={[Symbol.toPrimitive]:function(hint){events.push("key:"+hint);return "1"}};break;
case "uninitialized":key=delayed;break;
case "delayed-zero":proxy[NaN](0);key=delayed;break;
case "delayed-string":proxy[NaN]("147");key=delayed;break;
case "swap":var a=proxy[0],b=proxy[1];mapping[0]=1;mapping[1]=0;result={first_same:proxy[0]===b,second_same:proxy[1]===a,value:describe(proxy[0])};break;
case "alias-number":case "alias-string":var a=proxy[1];mapping[0]=mode==="alias-number"?1:"1";var b=proxy[0];result={same:a===b,cached:b===proxy[0],source_same:Function.prototype.toString.call(a)===Function.prototype.toString.call(b),value:describe(b)};break;
case "object-slot":var text="1",slot={[Symbol.toPrimitive]:function(hint){events.push("slot:"+hint);return text}};mapping[0]=slot;var a=proxy[0];text="2";result={same:a===proxy[0],value:describe(a)};break;
case "object-slot-two":function makeSlot(){return {[Symbol.toPrimitive]:function(hint){events.push("slot:"+hint);return "1"}}}mapping[0]=makeSlot();var a=proxy[0];mapping[0]=makeSlot();var b=proxy[0];result={same:a===b,source_same:Function.prototype.toString.call(a)===Function.prototype.toString.call(b),value:describe(b)};break;
case "cache-key-change":var a=proxy[0];proxy[NaN](0);result={same:a===proxy[0],value:describe(proxy[0])};break;
case "encoded-before":proxy[0]=encoded[1];break;
case "encoded-after":var a=proxy[0];proxy[0]=encoded[1];result={same:a===proxy[0],value:describe(proxy[0])};break;
case "mapping-empty":mapping.length=0;break;
}
if(result===null)result=describe(proxy[key]);
}catch(e){error=e&&e.name?"error:"+e.name:typeof e+":"+String(e)}
results.push({mode:mode,events:events,result:result,error:error});}
MODES
var report={results:results};if(typeof __callReport==="function")__callReport(report);else console.log(JSON.stringify(report));})();
`

var liveDispatchModes = []string{"numeric-0", "numeric-1", "string-empty", "numeric-string", "hex-string", "fraction", "out-of-range", "negative", "infinity", "negative-infinity", "undefined", "foo", "null", "true", "nan", "symbol", "object-key", "uninitialized", "delayed-zero", "delayed-string", "swap", "alias-number", "alias-string", "object-slot", "object-slot-two", "cache-key-change", "encoded-before", "encoded-after", "mapping-empty", "prefix-replaced"}

func liveDispatchProbes(input, reference, out, at string) error {
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	ref, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	var original struct {
		Program    []int64
		HandlerKey uint16 `json:"handler_key"`
	}
	if err = json.Unmarshal(ref, &original); err != nil {
		return err
	}
	if len(original.Program) != 270793 {
		return fmt.Errorf("unexpected original program identity")
	}
	when, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return fmt.Errorf("dispatch probes require the source's explicit -at timestamp: %w", err)
	}
	extraction, err := vm.ExtractLiveScript(string(source), when, original.HandlerKey)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(extraction.Program.Ints, original.Program) {
		return fmt.Errorf("original reference program differs from pure-Go source extraction")
	}
	module, encoded, err := originalDispatchModule(string(source))
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	modulePath := filepath.Join(out, "original-dispatch-module.js")
	if err = os.WriteFile(modulePath, []byte(module), 0600); err != nil {
		return err
	}
	if err = preprocess(modulePath, filepath.Join(out, "tools")); err != nil {
		return err
	}
	if err = astRun([]string{modulePath}, filepath.Join(out, "babel")); err != nil {
		return err
	}
	programJSON, _ := json.Marshal(original.Program)
	encodedJSON, _ := json.Marshal(encoded)
	delayed := -1
	for i, text := range encoded[:189] {
		if strings.HasSuffix(text, "a") {
			delayed = i
			break
		}
	}
	if delayed < 0 {
		return fmt.Errorf("original delayed-key handler not found")
	}
	modes := strings.Builder{}
	for _, mode := range liveDispatchModes {
		fmt.Fprintf(&modes, "run(%q);\n", mode)
	}
	script := strings.NewReplacer("MODULE", module, "PROGRAM", string(programJSON), "ORIGINAL_WORDS", fmt.Sprint(extraction.OriginalWords), "ENCODED", string(encodedJSON), "DELAYED", fmt.Sprint(delayed), "MODES", modes.String()).Replace(liveDispatchHarness)
	path := filepath.Join(out, "original-dispatch.js")
	if err = os.WriteFile(path, []byte(script), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	node, err := exec.CommandContext(ctx, "node", path).Output()
	if err != nil {
		if failure, ok := err.(*exec.ExitError); ok {
			_ = os.WriteFile(filepath.Join(out, "node-failed.log"), failure.Stderr, 0600)
		}
		return err
	}
	if !json.Valid(node) {
		return fmt.Errorf("invalid original dispatch JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), node, 0600); err != nil {
		return err
	}
	goja, err := runGojaReference(script)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "goja.json"), goja, 0600); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{"source_sha256": digest(source), "reference_sha256": digest(ref), "module_sha256": digest([]byte(module)), "script_sha256": digest([]byte(script)), "program_words": len(original.Program), "original_words": extraction.OriginalWords, "extraction_at": at, "time_key": extraction.TimeKey, "program_matches_go_extraction": true, "delayed_slot": delayed, "cases": len(liveDispatchModes), "command": []string{"node", path}, "scope": "Original radix decoder and encrypted Proxy expression with decoded-source program input; application entrypoint not invoked. Ordinary controlled builtins, not complete arbitrary mutable realms."})
}

func emitLiveDispatchFixture(input, reference, out string) error {
	results, err := matchingOriginalResults(out)
	if err != nil {
		return err
	}
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	ref, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	module, encoded, err := originalDispatchModule(string(source))
	if err != nil {
		return err
	}
	script, err := os.ReadFile(filepath.Join(out, "original-dispatch.js"))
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
	if manifest["source_sha256"] != digest(source) || manifest["reference_sha256"] != digest(ref) || manifest["module_sha256"] != digest([]byte(module)) || manifest["script_sha256"] != digest(script) {
		return fmt.Errorf("dispatch oracle identity mismatch")
	}
	at, ok := manifest["extraction_at"].(string)
	if !ok {
		return fmt.Errorf("dispatch extraction timestamp missing")
	}
	when, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return err
	}
	var original struct {
		Program    []int64
		HandlerKey uint16 `json:"handler_key"`
		Handlers   []struct{ Source string }
	}
	if err = json.Unmarshal(ref, &original); err != nil {
		return err
	}
	extraction, err := vm.ExtractLiveScript(string(source), when, original.HandlerKey)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(extraction.Program.Ints, original.Program) {
		return fmt.Errorf("dispatch original program no longer matches source extraction")
	}
	expected := map[string]bool{}
	for _, mode := range liveDispatchModes {
		expected[mode] = true
	}
	seen := map[string]bool{}
	if len(results) != len(expected) {
		return fmt.Errorf("dispatch oracle case count mismatch")
	}
	for _, raw := range results {
		var result struct{ Mode string }
		if err = json.Unmarshal(raw, &result); err != nil {
			return err
		}
		if !expected[result.Mode] || seen[result.Mode] {
			return fmt.Errorf("invalid dispatch oracle case %s", result.Mode)
		}
		seen[result.Mode] = true
	}
	runtimeHashes := map[string]string{}
	for _, name := range []string{"node.json", "goja.json", "frida.json"} {
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			return err
		}
		runtimeHashes[name] = digest(b)
	}
	return writeJSON("vm/testdata/livedispatch-original.json", map[string]any{"source_sha256": digest(source), "reference_sha256": digest(ref), "module_sha256": digest([]byte(module)), "script_sha256": digest(script), "runtime_sha256": runtimeHashes, "original_runtimes": []string{"Node", "goja", "Frida QJS (non-strict Function context)"}, "encoded": encoded, "initial_key": extraction.Program.Ints[extraction.OriginalWords/2], "delayed_slot": manifest["delayed_slot"], "cases": results, "limitation": "Original encrypted Proxy/radix decoder on controlled ordinary intrinsics. The fixture retains the encoded-source pool and its one source-derived midpoint input, not a browser capture. No application bytecode execution or complete arbitrary mutable realm is established."})
}
