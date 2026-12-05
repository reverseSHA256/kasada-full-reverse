package main

// Build 904 slot 142 is the only new handler that touches the dispatch realm:
//
//	function(n,e,a,v,i,o){i[3][e(n)]=e(n),a(n,i[3])}
//
// i is the realm array the dispatch loop passes as [window,[Promise,W],t,u], so
// i[3] is the handler pool object. The handler writes one property onto it and
// then stores that object. The modes below are INPUT selectors; the decoded
// original handler runs first and its event order is the oracle.
import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const live904ControlHarness = `(function(){
var results=[],pool={},events=[],mode="",realm3;
function wire(x){if(x===undefined)return "undefined";if(x===realm3)return "realm3";if(x===null)return "null";if(typeof x==="object")return "object";return typeof x+":"+String(x)}
function watch(obj,label){return new Proxy(obj,{has:function(t,k){events.push("has:"+label+":"+String(k));return Reflect.has(t,k)},get:function(t,k){events.push("get:"+label+":"+String(k));return Reflect.get(t,k)},set:function(t,k,v){events.push("set:"+label+":"+String(k)+":"+wire(v));if(mode==="set-throw")throw "setter-failure";if(mode==="set-refused")return false;return Reflect.set(t,k,v)}})}
function run(op,m){
 mode=m;events=[];
 var target={};realm3=watch(target,"realm3");
 var realm=[globalThis,[Promise,{}],[],realm3];
 var key=m==="numeric-key"?7:"k";
 var value=m==="undefined-value"?undefined:23;
 var args=[key,value];
 var pos=0,outputs=[];
 var n={R:[17,{v:{},O:null}],U:undefined};
 function read(){events.push("read");if(pos>=args.length)throw "fixture-underflow";return args[pos++]}
 function store(f,x){events.push("store:"+wire(x));outputs.push(wire(x))}
 function scope(){events.push("scope");return n.R[1]}
 var error="";try{pool[op](n,read,store,scope,realm,[])}catch(e){error=String(e)}
 var ev=events.slice();
 var present=Object.prototype.hasOwnProperty.call(target,String(key));
 results.push({opcode:op,mode:m,events:ev,outputs:outputs,error:error,consumed:pos,provided:args.length,target_present:present,target_value:wire(target[String(key)]),target_keys:Object.keys(target)});
}
`

var live904ControlModes = []string{"normal", "numeric-key", "undefined-value", "set-throw", "set-refused"}
var live904ControlSlots = []int{142}

func live904ControlProbes(reference, out string) error {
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
	sources := map[int]string{}
	for _, h := range original.Handlers {
		sources[h.Opcode] = h.Source
	}
	var js strings.Builder
	js.WriteString(live904ControlHarness)
	for _, id := range live904ControlSlots {
		source, ok := sources[id]
		if !ok {
			return fmt.Errorf("missing original 904 handler %d", id)
		}
		fmt.Fprintf(&js, "pool[%d]=(%s);\n", id, source)
		for _, mode := range live904ControlModes {
			fmt.Fprintf(&js, "run(%d,%q);\n", id, mode)
		}
	}
	js.WriteString(`var report={runtime:typeof Frida!=="undefined"?"frida-qjs":"node",results:results};` +
		`if(typeof __controlReport==="function")__controlReport(report);else console.log(JSON.stringify(report));})();`)
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-control-904.js")
	if err = os.WriteFile(script, []byte(js.String()), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	nodeOut, err := exec.CommandContext(ctx, "node", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("original Node 904 control: %w: %s", err, nodeOut)
	}
	if !json.Valid(nodeOut) {
		return fmt.Errorf("original 904 control emitted invalid JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), nodeOut, 0600); err != nil {
		return err
	}
	gojaOut, err := runGojaReference(js.String())
	if err != nil {
		return fmt.Errorf("original goja 904 control: %w", err)
	}
	if err = os.WriteFile(filepath.Join(out, "goja.json"), gojaOut, 0600); err != nil {
		return err
	}
	decode := func(raw []byte) ([]map[string]any, error) {
		var report struct {
			Results []map[string]any `json:"results"`
		}
		err := json.Unmarshal(raw, &report)
		return report.Results, err
	}
	nodeCases, err := decode(nodeOut)
	if err != nil {
		return err
	}
	gojaCases, err := decode(gojaOut)
	if err != nil {
		return err
	}
	if len(nodeCases) != len(live904ControlSlots)*len(live904ControlModes) {
		return fmt.Errorf("904 control oracle count %d", len(nodeCases))
	}
	if len(gojaCases) != len(nodeCases) {
		return fmt.Errorf("goja produced %d cases, Node %d", len(gojaCases), len(nodeCases))
	}
	differences, engineCounts, err := live904EngineDifferences(out, nodeCases)
	if err != nil {
		return err
	}
	fixture := []map[string]any{}
	for _, id := range live904ControlSlots {
		cases := []map[string]any{}
		for _, c := range nodeCases {
			if fmt.Sprint(c["opcode"]) == fmt.Sprint(id) {
				cases = append(cases, c)
			}
		}
		fixture = append(fixture, map[string]any{"opcode": id, "source": sources[id], "cases": cases})
	}
	if err = writeJSON("vm/testdata/livecontrol904-original.json", map[string]any{
		"build": "j-1.2.904", "baseline": "node", "reference_sha256": digest(b),
		"node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"modes": live904ControlModes, "engine_differences": differences, "handlers": fixture,
	}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"reference_sha256": digest(b), "script_sha256": digest([]byte(js.String())),
		"node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"slots": live904ControlSlots, "modes": live904ControlModes,
		"cases": len(nodeCases), "engine_differences": len(differences), "engine_case_counts": engineCounts,
		"limitation": "One realm-object property write with controlled readers and a Proxy-observed pool object; not the real handler pool, dispatch permutation or application state.",
	})
}
