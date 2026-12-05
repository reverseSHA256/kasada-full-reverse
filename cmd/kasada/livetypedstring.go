package main

// The 904 program stringifies a Uint8Array of fingerprint bytes. Go returned
// "[object Uint8Array]" because the typed-array prototype had no join/toString.
// These probes record what the ORIGINAL engines do, including whether
// %TypedArray%.prototype.toString is the same function as Array's.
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

const liveTypedStringHarness = `(function(){
var results=[];
function wire(v){var t=typeof v;if(t==="string")return {kind:"string",text:v};if(t==="number")return {kind:"number",number:String(v)};if(t==="boolean")return {kind:"boolean",boolean:v};if(t==="undefined")return {kind:"undefined"};if(v===null)return {kind:"null"};return {kind:t}}
var proto=Object.getPrototypeOf(Uint8Array.prototype);
var cases=[
 {name:"identity",run:function(){return {
   toString_same_as_array:proto.toString===Array.prototype.toString,
   join_own:Object.prototype.hasOwnProperty.call(proto,"join"),
   tostring_own:Object.prototype.hasOwnProperty.call(proto,"toString"),
   join_length:proto.join.length,join_name:proto.join.name,
   tostring_length:proto.toString.length,tostring_name:proto.toString.name}}},
 {name:"string-of-bytes",run:function(){return String(new Uint8Array([1,2,3]))}},
 {name:"tostring-bytes",run:function(){return new Uint8Array([13,20,27]).toString()}},
 {name:"concat-coercion",run:function(){return ""+new Uint8Array([7,8])}},
 {name:"template-coercion",run:function(){return ` + "`" + `${new Uint8Array([9])}` + "`" + `}},
 {name:"empty",run:function(){return new Uint8Array(0).toString()}},
 {name:"single",run:function(){return new Uint8Array([0]).toString()}},
 {name:"zeros",run:function(){return new Uint8Array(3).toString()}},
 {name:"join-default",run:function(){return new Uint8Array([1,2,3]).join()}},
 {name:"join-dash",run:function(){return new Uint8Array([1,2,3]).join("-")}},
 {name:"join-empty",run:function(){return new Uint8Array([1,2,3]).join("")}},
 {name:"join-undefined",run:function(){return new Uint8Array([1,2,3]).join(undefined)}},
 {name:"join-null",run:function(){return new Uint8Array([1,2,3]).join(null)}},
 {name:"join-number",run:function(){return new Uint8Array([1,2,3]).join(0)}},
 {name:"join-object",run:function(){return new Uint8Array([1,2,3]).join({toString:function(){return "|"}})}},
 {name:"join-symbol",run:function(){return new Uint8Array([1,2]).join(Symbol("x"))}},
 {name:"join-on-plain-array",run:function(){return proto.join.call([4,5,6],"-")}},
 {name:"tostring-on-plain-object",run:function(){return proto.toString.call({length:2,0:"a",1:"b"})}},
 {name:"tostring-on-nullish",run:function(){return proto.toString.call(null)}},
 {name:"subarray-tostring",run:function(){return new Uint8Array([1,2,3,4]).subarray(1,3).toString()}},
 {name:"long",run:function(){var a=new Uint8Array(300);for(var i=0;i<300;i++)a[i]=(i*7+13)&255;var s=a.toString();return s.length+":"+s.slice(0,40)}}
];
for (var c of cases) {
  var out={name:c.name,result:null,error:""};
  try{var got=c.run();out.result=(got&&typeof got==="object"&&!Array.isArray(got))?{kind:"record",record:got}:wire(got)}
  catch(e){out.error=(e&&e.name)?("error:"+e.name):(typeof e+":"+String(e))}
  results.push(out);
}
var report={runtime:typeof Frida!=="undefined"?"frida-qjs":"node",results:results};
if(typeof __typedReport==="function")__typedReport(report);else console.log(JSON.stringify(report));})();`

func liveTypedStringProbes(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-typed-string.js")
	if err := os.WriteFile(script, []byte(liveTypedStringHarness), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	nodeOut, err := exec.CommandContext(ctx, "node", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("original Node typed string: %w: %s", err, nodeOut)
	}
	if !json.Valid(nodeOut) {
		return fmt.Errorf("typed string probe emitted invalid JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), nodeOut, 0600); err != nil {
		return err
	}
	gojaOut, err := runGojaReference(liveTypedStringHarness)
	if err != nil {
		return fmt.Errorf("original goja typed string: %w", err)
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
	if err = writeJSON("vm/testdata/livetypedstring-original.json", map[string]any{
		"baseline": "node", "node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"engine_differences": differences, "results": nodeCases,
	}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"script_sha256": digest([]byte(liveTypedStringHarness)),
		"node_sha256":   digest(nodeOut), "goja_sha256": digest(gojaOut),
		"cases": len(nodeCases), "engine_differences": len(differences),
		"limitation": "Uint8Array join/toString over a fixed case matrix; not the whole typed-array surface.",
	})
}
