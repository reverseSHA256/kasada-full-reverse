package main

// The 904 trace comparison includes thrown values, so the realm must reproduce
// V8's exact error messages, not merely the error type. These probes record the
// name and message the ORIGINAL engines produce for the operations the program
// actually performs.
import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"time"
)

const liveErrorWordingHarness = `(function(){
var results=[];
var cases=[
 {name:"bind-undefined",run:function(){Function.prototype.bind.call(undefined)}},
 {name:"bind-null",run:function(){Function.prototype.bind.call(null)}},
 {name:"bind-object",run:function(){Function.prototype.bind.call({})}},
 {name:"bind-string",run:function(){Function.prototype.bind.call("x")}},
 {name:"bind-number",run:function(){Function.prototype.bind.call(1)}},
 {name:"call-undefined-property",run:function(){var o={};o.missing()}},
 {name:"read-of-undefined",run:function(){var o;return o.x}},
 {name:"read-of-null",run:function(){var o=null;return o.x}},
 {name:"call-nonfunction",run:function(){var o={x:1};o.x()}},
 {name:"new-nonconstructor",run:function(){new (function(){}.bind({}).call)}},
 {name:"join-on-plain-array",run:function(){Object.getPrototypeOf(Uint8Array.prototype).join.call([1,2])}},
 {name:"tostring-on-null",run:function(){Object.getPrototypeOf(Uint8Array.prototype).toString.call(null)}},
 {name:"search-nullish-receiver",run:function(){String.prototype.search.call(null,/a/)}},
 {name:"search-symbol-arg",run:function(){"abc".search(Symbol("x"))}},
 {name:"regexp-search-nonobject",run:function(){RegExp.prototype[Symbol.search].call("x","abc")}},
 {name:"symbol-to-string",run:function(){return ""+Symbol("x")}},
 {name:"symbol-to-number",run:function(){return +Symbol("x")}},
 {name:"json-circular",run:function(){var a={};a.a=a;JSON.stringify(a)}},
 {name:"iterate-noniterable",run:function(){for (var v of {}) {}}},
 {name:"spread-noniterable",run:function(){return Math.max(...{})}},
 {name:"define-nonconfigurable",run:function(){"use strict";var o={};Object.defineProperty(o,"x",{value:1});Object.defineProperty(o,"x",{value:2})}},
 {name:"frozen-write-strict",run:function(){"use strict";var o=Object.freeze({x:1});o.x=2}},
 {name:"regexp-bad-flags",run:function(){return new RegExp("a","q")}},
 {name:"regexp-bad-pattern",run:function(){return new RegExp("(")}},
 {name:"array-invalid-length",run:function(){return new Array(-1)}},
 {name:"tostring-tag-call",run:function(){return Object.prototype.toString.call(undefined)}},
 {name:"string-tostring-on-number",run:function(){String.prototype.toString.call(1)}},
 {name:"string-valueof-on-number",run:function(){String.prototype.valueOf.call(1)}},
 {name:"number-tostring-on-string",run:function(){Number.prototype.toString.call("x")}},
 {name:"number-valueof-on-string",run:function(){Number.prototype.valueOf.call("x")}},
 {name:"boolean-tostring-on-number",run:function(){Boolean.prototype.toString.call(1)}},
 {name:"boolean-valueof-on-number",run:function(){Boolean.prototype.valueOf.call(1)}},
 {name:"symbol-tostring-on-number",run:function(){Symbol.prototype.toString.call(1)}},
 {name:"symbol-description-on-number",run:function(){return Object.getOwnPropertyDescriptor(Symbol.prototype,"description").get.call(1)}}
];
for (var c of cases) {
  var out={name:c.name,threw:false,errorName:null,message:null,returned:null};
  try{var v=c.run();out.returned=(typeof v==="string")?v:String(v)}
  catch(e){out.threw=true;out.errorName=(e&&e.name)?e.name:typeof e;out.message=(e&&e.message!==undefined)?String(e.message):String(e)}
  results.push(out);
}
var report={runtime:typeof Frida!=="undefined"?"frida-qjs":"node",results:results};
if(typeof __errorReport==="function")__errorReport(report);else console.log(JSON.stringify(report));})();`

func liveErrorWordingProbes(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-error-wording.js")
	if err := os.WriteFile(script, []byte(liveErrorWordingHarness), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	nodeOut, err := exec.CommandContext(ctx, "node", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("original Node error wording: %w: %s", err, nodeOut)
	}
	if !json.Valid(nodeOut) {
		return fmt.Errorf("error wording probe emitted invalid JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), nodeOut, 0600); err != nil {
		return err
	}
	gojaOut, err := runGojaReference(liveErrorWordingHarness)
	if err != nil {
		return fmt.Errorf("original goja error wording: %w", err)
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
	differences := []map[string]any{}
	for _, engine := range []string{"goja", "frida"} {
		raw, err := os.ReadFile(filepath.Join(out, engine+".json"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		observed, err := decode(raw)
		if err != nil {
			return err
		}
		byName := map[string]map[string]any{}
		for _, c := range observed {
			byName[fmt.Sprint(c["name"])] = c
		}
		for _, baseline := range nodeCases {
			name := fmt.Sprint(baseline["name"])
			if got, ok := byName[name]; !ok || !reflect.DeepEqual(baseline, got) {
				differences = append(differences, map[string]any{"engine": engine, "case": name,
					"node": baseline, "observed": byName[name]})
			}
		}
	}
	if err = writeJSON("vm/testdata/liveerrorwording-original.json", map[string]any{
		"baseline": "node", "node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"engine_differences": differences, "results": nodeCases,
	}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"script_sha256": digest([]byte(liveErrorWordingHarness)),
		"node_sha256":   digest(nodeOut), "goja_sha256": digest(gojaOut),
		"cases": len(nodeCases), "engine_differences": len(differences),
		"limitation": "Error name and message for a fixed set of operations the 904 program performs; not every error site in the realm.",
	})
}
