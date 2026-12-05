package main

// Array.prototype methods the 904 program reaches that the Go realm lacked.
// indexOf was hidden from the realm-gap harvest because String.prototype also
// has one; the step comparison found it. These probes record the ORIGINAL
// behaviour, including holes, NaN handling, fromIndex clamping and the errors.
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

const liveArrayExtraHarness = `(function(){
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
var cases=[
 {name:"identity",run:function(){var out={};for(var k of ["indexOf","lastIndexOf","includes","at","pop","shift","reverse","every","some","find","findIndex","fill","entries","reduceRight","flat"])out[k]=typeof Array.prototype[k]+"/"+Array.prototype[k].length+"/"+Array.prototype[k].name;return out}},
 {name:"indexOf-hit",run:function(){return [5,6,7].indexOf(6)}},
 {name:"indexOf-miss",run:function(){return [5,6,7].indexOf(9)}},
 {name:"indexOf-from",run:function(){return [5,6,5].indexOf(5,1)}},
 {name:"indexOf-negative-from",run:function(){return [5,6,5].indexOf(5,-1)}},
 {name:"indexOf-from-beyond",run:function(){return [5].indexOf(5,9)}},
 {name:"indexOf-nan",run:function(){return [NaN].indexOf(NaN)}},
 {name:"indexOf-holes",run:function(){return holes().indexOf(undefined)}},
 {name:"indexOf-strict",run:function(){return [1,2].indexOf("1")}},
 {name:"indexOf-arraylike",run:function(){return Array.prototype.indexOf.call({length:2,0:"a",1:"b"},"b")}},
 {name:"indexOf-nullish",run:function(){return Array.prototype.indexOf.call(null,1)}},
 {name:"lastIndexOf-hit",run:function(){return [5,6,5].lastIndexOf(5)}},
 {name:"lastIndexOf-from",run:function(){return [5,6,5].lastIndexOf(5,1)}},
 {name:"lastIndexOf-negative",run:function(){return [5,6,5].lastIndexOf(5,-2)}},
 {name:"includes-hit",run:function(){return [1,2].includes(2)}},
 {name:"includes-nan",run:function(){return [NaN].includes(NaN)}},
 {name:"includes-holes",run:function(){return holes().includes(undefined)}},
 {name:"includes-from",run:function(){return [1,2,1].includes(1,1)}},
 {name:"at-positive",run:function(){return [1,2,3].at(1)}},
 {name:"at-negative",run:function(){return [1,2,3].at(-1)}},
 {name:"at-out-of-range",run:function(){return [1].at(5)}},
 {name:"at-fractional",run:function(){return [1,2,3].at(1.7)}},
 {name:"pop-basic",run:function(){var a=[1,2];var v=a.pop();return [v,a.length]}},
 {name:"pop-empty",run:function(){var a=[];var v=a.pop();return [String(v),a.length]}},
 {name:"pop-holes",run:function(){var a=holes();var v=a.pop();return [String(v),a.length]}},
 {name:"shift-basic",run:function(){var a=[1,2];var v=a.shift();return [v,a.length,a[0]]}},
 {name:"shift-empty",run:function(){var a=[];var v=a.shift();return [String(v),a.length]}},
 {name:"reverse-basic",run:function(){return [1,2,3].reverse()}},
 {name:"reverse-holes",run:function(){var a=holes().reverse();return [a.length,String(a[0]),String(a[3])]}},
 {name:"every-true",run:function(){return [2,4].every(function(x){return x%2===0})}},
 {name:"every-false",run:function(){return [2,3].every(function(x){return x%2===0})}},
 {name:"every-empty",run:function(){return [].every(function(){return false})}},
 {name:"every-holes",run:function(){var seen=[];holes().every(function(v,i){seen.push(i);return true});return seen.join(",")}},
 {name:"every-not-callable",run:function(){return [1].every(1)}},
 {name:"some-true",run:function(){return [1,2].some(function(x){return x>1})}},
 {name:"some-false",run:function(){return [1].some(function(x){return x>1})}},
 {name:"some-empty",run:function(){return [].some(function(){return true})}},
 {name:"find-hit",run:function(){return [1,2,3].find(function(x){return x>1})}},
 {name:"find-miss",run:function(){return String([1].find(function(x){return x>1}))}},
 {name:"find-holes",run:function(){var seen=[];holes().find(function(v,i){seen.push(i);return false});return seen.join(",")}},
 {name:"findIndex-hit",run:function(){return [1,2,3].findIndex(function(x){return x>1})}},
 {name:"findIndex-miss",run:function(){return [1].findIndex(function(x){return x>1})}},
 {name:"fill-basic",run:function(){return [1,2,3].fill(0)}},
 {name:"fill-range",run:function(){return [1,2,3].fill(0,1,2)}},
 {name:"fill-negative",run:function(){return [1,2,3].fill(9,-1)}},
 {name:"entries-basic",run:function(){var out=[];for(var e of [7,8].entries())out.push(e[0]+":"+e[1]);return out.join(",")}},
 {name:"reduceRight-basic",run:function(){return ["a","b","c"].reduceRight(function(a,b){return a+b})}},
 {name:"reduceRight-initial",run:function(){return ["a","b"].reduceRight(function(a,b){return a+b},"z")}},
 {name:"reduceRight-empty",run:function(){return [].reduceRight(function(a,b){return a+b})}},
 {name:"flat-basic",run:function(){return [1,[2,[3]]].flat()}},
 {name:"flat-depth",run:function(){return [1,[2,[3]]].flat(2)}},
 {name:"flat-holes",run:function(){return holes().flat()}}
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

func liveArrayExtraProbes(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-array-extra.js")
	if err := os.WriteFile(script, []byte(liveArrayExtraHarness), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	nodeOut, err := exec.CommandContext(ctx, "node", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("original Node array extras: %w: %s", err, nodeOut)
	}
	if !json.Valid(nodeOut) {
		return fmt.Errorf("array extras probe emitted invalid JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), nodeOut, 0600); err != nil {
		return err
	}
	gojaOut, err := runGojaReference(liveArrayExtraHarness)
	if err != nil {
		return fmt.Errorf("original goja array extras: %w", err)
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
	if err = writeJSON("vm/testdata/livearrayextra-original.json", map[string]any{
		"baseline": "node", "node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"engine_differences": differences, "results": nodeCases,
	}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"script_sha256": digest([]byte(liveArrayExtraHarness)),
		"node_sha256":   digest(nodeOut), "goja_sha256": digest(gojaOut),
		"cases": len(nodeCases), "engine_differences": len(differences),
		"limitation": "indexOf, lastIndexOf, includes, at, pop, shift, reverse, every, some, find, findIndex, fill, entries, reduceRight and flat over a fixed case matrix; sort and the locale methods are not covered.",
	})
}
