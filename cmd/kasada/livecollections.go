package main

// The 904 program constructs Set and WeakMap. Map and WeakSet come with them,
// so all four are probed together. These record what the ORIGINAL engines do,
// including SameValueZero keying, insertion order, chaining and the errors for
// non-object weak keys and callless construction.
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

const liveCollectionsHarness = `(function(){
var results=[];
function wire(v){
 if(v===null)return {kind:"null"};
 var t=typeof v;
 if(t==="string")return {kind:"string",text:v};
 if(t==="number")return {kind:"number",text:String(v)};
 if(t==="boolean")return {kind:"boolean",boolean:v};
 if(t==="undefined")return {kind:"undefined"};
 if(Array.isArray(v))return {kind:"array",items:v.map(String)};
 if(t==="object")return {kind:"object",tag:Object.prototype.toString.call(v)};
 return {kind:t}}
var cases=[
 {name:"identity",run:function(){return {
   Set:typeof Set+"/"+Set.length+"/"+Set.name,
   Map:typeof Map+"/"+Map.length+"/"+Map.name,
   WeakMap:typeof WeakMap+"/"+WeakMap.length+"/"+WeakMap.name,
   WeakSet:typeof WeakSet+"/"+WeakSet.length+"/"+WeakSet.name,
   setTag:Object.prototype.toString.call(new Set()),
   mapTag:Object.prototype.toString.call(new Map()),
   weakMapTag:Object.prototype.toString.call(new WeakMap()),
   weakSetTag:Object.prototype.toString.call(new WeakSet())}}},
 {name:"set-empty-size",run:function(){return new Set().size}},
 {name:"set-add-size",run:function(){var s=new Set();s.add(1);s.add(2);s.add(1);return s.size}},
 {name:"set-add-returns-self",run:function(){var s=new Set();return s.add(1)===s}},
 {name:"set-has",run:function(){var s=new Set();s.add("a");return [s.has("a"),s.has("b")]}},
 {name:"set-delete",run:function(){var s=new Set();s.add(1);return [s.delete(1),s.delete(1),s.size]}},
 {name:"set-samevaluezero",run:function(){var s=new Set();s.add(NaN);s.add(NaN);s.add(0);s.add(-0);return s.size}},
 {name:"set-object-identity",run:function(){var a={},b={};var s=new Set();s.add(a);s.add(b);s.add(a);return [s.size,s.has(a),s.has({})]}},
 {name:"set-from-iterable",run:function(){return new Set([3,1,3,2]).size}},
 {name:"set-order",run:function(){var s=new Set([3,1,2]);var out=[];s.forEach(function(v){out.push(v)});return out}},
 {name:"set-clear",run:function(){var s=new Set([1,2]);s.clear();return s.size}},
 {name:"set-no-new",run:function(){return Set(1)}},
 {name:"set-values-spread",run:function(){return Array.from(new Set([5,6]))}},

 {name:"map-basics",run:function(){var m=new Map();m.set("a",1);m.set("a",2);return [m.size,m.get("a"),m.has("a"),m.get("z")]}},
 {name:"map-set-returns-self",run:function(){var m=new Map();return m.set(1,1)===m}},
 {name:"map-object-key",run:function(){var k={};var m=new Map();m.set(k,"v");return [m.get(k),m.get({})]}},
 {name:"map-samevaluezero",run:function(){var m=new Map();m.set(NaN,"n");m.set(-0,"z");return [m.get(NaN),m.get(0),m.size]}},
 {name:"map-delete",run:function(){var m=new Map([[1,"a"]]);return [m.delete(1),m.delete(1),m.size]}},
 {name:"map-from-entries",run:function(){var m=new Map([[1,"a"],[2,"b"]]);return [m.size,m.get(2)]}},
 {name:"map-no-new",run:function(){return Map()}},

 {name:"weakmap-basics",run:function(){var k={};var w=new WeakMap();w.set(k,7);return [w.get(k),w.has(k),w.has({}),w.get({})]}},
 {name:"weakmap-set-returns-self",run:function(){var w=new WeakMap();var k={};return w.set(k,1)===w}},
 {name:"weakmap-primitive-key-set",run:function(){var w=new WeakMap();return w.set(1,2)}},
 {name:"weakmap-primitive-key-get",run:function(){var w=new WeakMap();return w.get(1)}},
 {name:"weakmap-primitive-key-has",run:function(){var w=new WeakMap();return w.has(1)}},
 {name:"weakmap-delete",run:function(){var k={};var w=new WeakMap([[k,1]]);return [w.delete(k),w.delete(k)]}},
 {name:"weakmap-no-size",run:function(){return typeof new WeakMap().size}},
 {name:"weakmap-function-key",run:function(){var f=function(){};var w=new WeakMap();w.set(f,"fn");return w.get(f)}},
 {name:"weakmap-no-new",run:function(){return WeakMap()}},

 {name:"weakset-basics",run:function(){var k={};var w=new WeakSet();w.add(k);return [w.has(k),w.has({})]}},
 {name:"weakset-primitive",run:function(){return new WeakSet().add(1)}},
 {name:"weakset-no-new",run:function(){return WeakSet()}}
];
for (var c of cases) {
  var out={name:c.name,result:null,error:""};
  try{
    var got=c.run();
    if(got&&typeof got==="object"&&!Array.isArray(got)&&Object.getPrototypeOf(got)===Object.prototype) out.result={kind:"record",record:got};
    else out.result=wire(got);
  }catch(e){out.error=(e&&e.name)?("error:"+e.name+":"+e.message):(typeof e+":"+String(e))}
  results.push(out);
}
var report={runtime:typeof Frida!=="undefined"?"frida-qjs":"node",results:results};
if(typeof __collectionsReport==="function")__collectionsReport(report);else console.log(JSON.stringify(report));})();`

func liveCollectionsProbes(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-collections.js")
	if err := os.WriteFile(script, []byte(liveCollectionsHarness), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	nodeOut, err := exec.CommandContext(ctx, "node", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("original Node collections: %w: %s", err, nodeOut)
	}
	if !json.Valid(nodeOut) {
		return fmt.Errorf("collections probe emitted invalid JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), nodeOut, 0600); err != nil {
		return err
	}
	gojaOut, err := runGojaReference(liveCollectionsHarness)
	if err != nil {
		return fmt.Errorf("original goja collections: %w", err)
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
	if err = writeJSON("vm/testdata/livecollections-original.json", map[string]any{
		"baseline": "node", "node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"engine_differences": differences, "results": nodeCases,
	}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"script_sha256": digest([]byte(liveCollectionsHarness)),
		"node_sha256":   digest(nodeOut), "goja_sha256": digest(gojaOut),
		"cases": len(nodeCases), "engine_differences": len(differences),
		"limitation": "Set/Map/WeakMap/WeakSet construction, keying and the common methods; not iterators, species or garbage-collection behaviour.",
	})
}
