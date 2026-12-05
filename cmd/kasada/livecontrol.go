package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/dop251/goja/parser"
)

// Only these short original helper bodies are extracted with this scanner.
// They contain no regexes/templates/comments; a Go parser validates the result.
func liveControlHelper(src, name string) (string, error) {
	start := strings.Index(src, "function "+name+"(")
	if start < 0 {
		return "", fmt.Errorf("missing original helper %s", name)
	}
	open := strings.IndexByte(src[start:], '{')
	if open < 0 {
		return "", fmt.Errorf("missing helper body")
	}
	depth := 0
	for at := start + open; at < len(src); at++ {
		switch src[at] {
		case '\'', '"':
			q := src[at]
			for at++; at < len(src) && src[at] != q; at++ {
				if src[at] == '\\' {
					at++
				}
			}
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				s := src[start : at+1]
				_, err := parser.ParseFile(nil, "original-"+name+".js", s, 0)
				return s, err
			}
		}
	}
	return "", fmt.Errorf("unbalanced original helper %s", name)
}

const liveControlHarness = `(function(){var results=[],pool={};
function run(op,scenario){var events=[],args=[],pos=0,outputs=[],parent={v:[],R:[0],_:"parent-this",T:"parent-callee"},caller=[19,parent,"old-result"],scope={v:[],R:caller,O:parent,_:"child-this",T:"child-callee"},regs=[17,scope,"child-result"],state={R:regs},ret;
if(op===39||op===66)args=[23];if(op===14||op===187)args=[77];if([35,74,86,104,165].indexOf(op)>=0)args=[5];if(op===140)args=[91];if(op===113||op===115)args=[scenario==="falsy"?0:1,91];
if(scenario==="finally")scope.y=77;if(scenario==="zero-finally")scope.y=0;if(scenario==="parent-catch")parent.S=88;if(scenario==="finally-only"){scope.y=77;parent.S=88}if(scenario==="local-catch")scope.S=66;
if(scenario==="pending")state.U={$:41};if(scenario==="null-pending")state.U=null;
if(scenario==="parked-return")scope.g={$:29};if(scenario==="parked-jump"){scope.j=92;scope.p=2;scope.y=77}if(scenario==="last-jump"){scope.j=92;scope.p=1;scope.y=77}
if(scenario==="saved-throw"){scope.v[5]={$:37};parent.S=88}
if(scenario==="restore"){scope.v[5]={a:{$:29},o:92,i:2}}
if(scenario==="restore-pending"){scope.v[5]={a:{$:29},o:92,i:2};state.U={$:41}}
if(scenario==="restore-return"){scope.v[5]={a:{$:29},o:92,i:2};scope.g={$:31}}
if(scenario==="restore-jump"){scope.v[5]={a:{$:29},o:92,i:2};scope.j=71}
if(scenario==="save"){scope.g={$:29};scope.j=92;scope.p=2}
if(scenario==="pending-and-jump"){state.U={$:41};scope.j=92;scope.p=2;scope.y=77;parent.S=88}
if(scenario==="return-and-jump"){scope.g={$:29};scope.j=92;scope.p=1;scope.y=77}
if(scenario==="return-and-saved-throw"){scope.g={$:29};scope.v[5]={$:37};parent.S=88}
if(scenario==="pending-and-local-catch"){state.U={$:41};scope.S=66;scope.j=92;scope.p=2}
function wire(x){if(x===undefined)return "undefined";if(x===state)return "state";if(x===null)return "null";if(typeof x==="object"){var o={};for(var k of ["$","a","o","i"]){if(Object.prototype.hasOwnProperty.call(x,k))o[k]=wire(x[k])}return o}return typeof x+":"+String(x)}
function read(){events.push("read");if(pos>=args.length)throw "fixture-underflow";return args[pos++]}
function store(n,x){events.push("store");outputs.push(wire(x))}
function getScope(n){events.push("scope");return n.R[1]}
var error="";try{ret=pool[op](state,read,store,getScope,["global",["promise","regenerator"],"program","dispatch"],[j,D,function(){return {R:[0]}},function(){},"metadata",read])}catch(e){error=wire(e)}
function snap(s){return {g:wire(s.g),j:wire(s.j),p:wire(s.p),y:wire(s.y),S:wire(s.S),slot_present:5 in s.v,slot:wire(s.v[5])}}
results.push({opcode:op,scenario:scenario,events:events,outputs:outputs,consumed:pos,error:error,result:wire(ret),active:state.R===regs?"child":state.R===caller?"caller":"trampoline",pc:wire(state.R[0]),r2:wire(state.R[2]),pending:wire(state.U),child:snap(scope),parent:snap(parent)})}
`

func liveControlProbes(input, reference, out string) error {
	src, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	var original struct {
		Handlers []struct {
			Opcode int
			Source string
		}
	}
	if err = json.Unmarshal(b, &original); err != nil {
		return err
	}
	var js strings.Builder
	js.WriteString(liveControlHarness)
	helpers := map[string]string{}
	for _, name := range []string{"f", "j", "D"} {
		s, err := liveControlHelper(string(src), name)
		if err != nil {
			return err
		}
		helpers[name] = digest([]byte(s))
		js.WriteString(s)
		js.WriteByte('\n')
	}
	scenarios := map[int][]string{
		13: {"normal"}, 14: {"normal"}, 35: {"normal", "restore", "restore-pending", "restore-return", "restore-jump"}, 37: {"normal"},
		39: {"normal", "finally", "zero-finally", "pending", "parked-jump"}, 58: {"normal"}, 62: {"normal"}, 66: {"normal", "parent-catch", "local-catch", "finally-only"},
		74: {"normal", "save"}, 76: {"normal"}, 77: {"normal", "finally", "pending"},
		86: {"normal", "pending", "parked-return", "parked-jump", "last-jump", "saved-throw", "pending-and-jump", "return-and-jump", "return-and-saved-throw", "pending-and-local-catch", "null-pending"},
		94: {"normal", "pending", "null-pending"}, 104: {"normal"}, 113: {"truthy", "falsy"}, 115: {"truthy", "falsy"}, 125: {"normal"}, 140: {"normal"}, 160: {"normal"}, 165: {"normal", "pending", "null-pending"}, 168: {"normal", "pending", "null-pending"}, 187: {"normal"},
	}
	count := 0
	for _, h := range original.Handlers {
		cases, ok := scenarios[h.Opcode]
		if !ok {
			continue
		}
		fmt.Fprintf(&js, "pool[%d]=(%s);\n", h.Opcode, h.Source)
		for _, scenario := range cases {
			fmt.Fprintf(&js, "run(%d,%q);\n", h.Opcode, scenario)
			count++
		}
	}
	js.WriteString(`var report={results:results};if(typeof __controlReport==="function")__controlReport(report);else console.log(JSON.stringify(report));})();`)
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-control.js")
	if err = os.WriteFile(script, []byte(js.String()), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := exec.CommandContext(ctx, "node", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("original control Node: %w: %s", err, result)
	}
	if !json.Valid(result) {
		return fmt.Errorf("invalid original control JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), result, 0600); err != nil {
		return err
	}
	goja, err := runGojaReference(js.String())
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "goja.json"), goja, 0600); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{"source_sha256": digest(src), "reference_sha256": digest(b), "script_sha256": digest([]byte(js.String())), "helpers_sha256": helpers, "handlers": len(scenarios), "cases": count, "limitation": "Exact original handlers and return/throw helpers, controlled helper operands and plain scope objects. No bytecode dispatch, browser or complete application."})
}
