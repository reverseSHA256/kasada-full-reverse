package main

// Array.prototype.sort and Array.of, the two Array members the live
// j-1.2.917 program reaches that the Go realm lacked. Both were found from the
// program's own trace, not guessed: the undefined-callee TypeErrors at steps
// 373,961 and 381,781 of evidence/2026-10-21/replay-full carry the member
// chains "Object fromEntries ... Array of" and "Object keys sort", and the
// second one ends the fingerprint collection, so no key material is derived
// and no /tl body is posted.
//
// sort is the delicate one: the default comparator is ToString, holes and
// undefined sort last regardless of the comparator, the sort is stable, and a
// comparator that throws propagates. These probes record the ORIGINAL
// behaviour for every one of those rules.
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

const liveArraySortHarness = `(function(){
var results=[];
function wire(v){
 if(v===null)return {kind:"null"};
 var t=typeof v;
 if(t==="string")return {kind:"string",text:v};
 if(t==="number")return {kind:"number",text:String(v)};
 if(t==="boolean")return {kind:"boolean",boolean:v};
 if(t==="undefined")return {kind:"undefined"};
 if(Array.isArray(v))return {kind:"array",items:v.map(function(x){return x===undefined?"<u>":String(x)})};
 if(t==="object")return {kind:"object",tag:Object.prototype.toString.call(v)};
 return {kind:t}}
function holes(){var a=[1];a[3]=4;return a}
// Reports length, every own index that is present, and the hole positions, so
// a fixture difference in hole handling cannot hide behind a joined string.
function shape(a){var out=[];for(var i=0;i<a.length;i++)out.push(i in a?String(a[i]):"<hole>");return out.join("|")+"#"+a.length}
var numeric=function(x,y){return x-y};
var cases=[
 {name:"identity",run:function(){return "sort:"+typeof Array.prototype.sort+"/"+Array.prototype.sort.length+"/"+Array.prototype.sort.name+" of:"+typeof Array.of+"/"+Array.of.length+"/"+Array.of.name}},
 {name:"sort-default-strings",run:function(){return ["c","a","b"].sort()}},
 {name:"sort-default-numbers",run:function(){return [10,9,1,2].sort()}},
 {name:"sort-default-mixed",run:function(){return [20,3,"10",1].sort()}},
 {name:"sort-default-tostring",run:function(){return [{toString:function(){return "b"}},{toString:function(){return "a"}}].sort().map(String)}},
 {name:"sort-comparator-numeric",run:function(){return [10,9,1,2].sort(numeric)}},
 {name:"sort-comparator-descending",run:function(){return [1,3,2].sort(function(x,y){return y-x})}},
 {name:"sort-comparator-zero-stable",run:function(){var a=[{k:"a",v:1},{k:"b",v:1},{k:"c",v:1}];return a.sort(function(x,y){return x.v-y.v}).map(function(e){return e.k}).join("")}},
 {name:"sort-stable-long",run:function(){var a=[];for(var i=0;i<32;i++)a.push({i:i,g:i%2});return a.sort(function(x,y){return x.g-y.g}).map(function(e){return e.i}).join(",")}},
 {name:"sort-comparator-nan",run:function(){return [3,1,2].sort(function(){return NaN})}},
 {name:"sort-comparator-fractional",run:function(){return [3,1,2].sort(function(x,y){return (x-y)/1000})}},
 {name:"sort-comparator-string-result",run:function(){return [3,1,2].sort(function(x,y){return String(x-y)})}},
 {name:"sort-undefined-last",run:function(){return [3,undefined,1].sort(numeric).map(String)}},
 {name:"sort-undefined-comparator-not-called",run:function(){var seen=0;[1,undefined,2].sort(function(x,y){seen++;return x-y});return seen}},
 {name:"sort-holes-last",run:function(){return shape(holes().sort(numeric))}},
 {name:"sort-holes-default",run:function(){return shape(holes().sort())}},
 {name:"sort-holes-and-undefined",run:function(){var a=[2];a[1]=undefined;a[3]=1;return shape(a.sort(numeric))}},
 {name:"sort-empty",run:function(){return shape([].sort())}},
 {name:"sort-single",run:function(){return shape([7].sort())}},
 {name:"sort-returns-same-object",run:function(){var a=[2,1];return a.sort()===a}},
 {name:"sort-in-place",run:function(){var a=[2,1];a.sort();return a.join(",")}},
 {name:"sort-comparator-not-callable",run:function(){return [1,2].sort(1)}},
 {name:"sort-comparator-null",run:function(){return [2,1].sort(null)}},
 {name:"sort-comparator-undefined",run:function(){return [2,1].sort(undefined)}},
 {name:"sort-comparator-throws",run:function(){return [3,1,2].sort(function(){throw new RangeError("stop")})}},
 {name:"sort-nullish-receiver",run:function(){return Array.prototype.sort.call(null)}},
 {name:"sort-arraylike",run:function(){var o={length:3,0:"c",1:"a",2:"b"};Array.prototype.sort.call(o);return o[0]+o[1]+o[2]}},
 {name:"sort-arraylike-holes",run:function(){var o={length:3,0:"c",2:"a"};Array.prototype.sort.call(o);return (0 in o)+","+(1 in o)+","+(2 in o)+","+String(o[0])}},
 {name:"sort-string-receiver",run:function(){return Array.prototype.sort.call("ba")}},
 {name:"sort-tostring-order",run:function(){var seen=[];[{toString:function(){seen.push("x");return "b"}},{toString:function(){seen.push("y");return "a"}}].sort();return seen.join(",")}},
 {name:"sort-negative-zero",run:function(){return [0,-0].sort(numeric).map(function(x){return Object.is(x,-0)?"-0":"0"}).join(",")}},
 {name:"sort-keys-after-sort",run:function(){var a=[2,1];a.sort();return Object.keys(a).join(",")}},
 {name:"of-basic",run:function(){return Array.of(1,2,3)}},
 {name:"of-empty",run:function(){return shape(Array.of())}},
 {name:"of-single-number",run:function(){return shape(Array.of(7))}},
 {name:"of-undefined-arg",run:function(){return shape(Array.of(undefined))}},
 {name:"of-is-array",run:function(){return Array.isArray(Array.of(1))}},
 {name:"of-holes",run:function(){return shape(Array.of(1,undefined,3))}},
 {name:"of-this-not-callable",run:function(){return shape(Array.of.call(undefined,1,2))}},
 {name:"of-this-constructor",run:function(){function C(n){this.length=0;this.tag=n}var r=Array.of.call(C,"a","b");return r.tag+"/"+r.length+"/"+r[0]+r[1]}}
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
if(typeof __arrayReport==="function")__arrayReport(report);else console.log(JSON.stringify(report));})();`

func liveArraySortProbes(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-array-sort.js")
	if err := os.WriteFile(script, []byte(liveArraySortHarness), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	nodeOut, err := exec.CommandContext(ctx, "node", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("original Node array sort: %w: %s", err, nodeOut)
	}
	if !json.Valid(nodeOut) {
		return fmt.Errorf("array sort probe emitted invalid JSON: %s", nodeOut)
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), nodeOut, 0600); err != nil {
		return err
	}
	gojaOut, err := runGojaReference(liveArraySortHarness)
	if err != nil {
		return fmt.Errorf("original goja array sort: %w", err)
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
	if err = writeJSON("vm/testdata/livearraysort-original.json", map[string]any{
		"baseline": "node", "node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"engine_differences": differences, "results": nodeCases,
	}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"script_sha256": digest([]byte(liveArraySortHarness)),
		"node_sha256":   digest(nodeOut), "goja_sha256": digest(gojaOut),
		"cases": len(nodeCases), "engine_differences": len(differences),
		"limitation": "Array.prototype.sort and Array.of over a fixed case matrix: " +
			"default ToString comparator, supplied comparators including NaN, " +
			"fractional and string results, stability, undefined and hole " +
			"placement, array-like and nullish receivers, and Array.of with a " +
			"constructor this. toSorted, toReversed and the locale methods are " +
			"not covered.",
	})
}
