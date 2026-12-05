package main

// The 904 trace reads Array.prototype.keys/filter/reduce and
// Number.prototype.toFixed, which the Go realm did not implement. These probes
// record what the ORIGINAL engines do, including callback argument order,
// holes, abrupt completions and toFixed rounding.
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

const liveProtoExtraHarness = `(function(){
var results=[];
function wire(v){
 if(v===null)return {kind:"null"};
 var t=typeof v;
 if(t==="string")return {kind:"string",text:v};
 if(t==="number")return {kind:"number",text:String(v)};
 if(t==="boolean")return {kind:"boolean",boolean:v};
 if(t==="undefined")return {kind:"undefined"};
 if(Array.isArray(v))return {kind:"array",length:v.length,items:v.map(function(x){return x===undefined?"<hole-or-undefined>":String(x)})};
 if(t==="object")return {kind:"object",tag:Object.prototype.toString.call(v)};
 return {kind:t}}
var cases=[
 {name:"identity",run:function(){return {
   keys:typeof Array.prototype.keys+"/"+Array.prototype.keys.length+"/"+Array.prototype.keys.name,
   filter:typeof Array.prototype.filter+"/"+Array.prototype.filter.length+"/"+Array.prototype.filter.name,
   reduce:typeof Array.prototype.reduce+"/"+Array.prototype.reduce.length+"/"+Array.prototype.reduce.name,
   toFixed:typeof Number.prototype.toFixed+"/"+Number.prototype.toFixed.length+"/"+Number.prototype.toFixed.name}}},
 {name:"keys-basic",run:function(){return Array.from([7,8,9].keys())}},
 {name:"keys-empty",run:function(){return Array.from([].keys())}},
 {name:"keys-holes",run:function(){var a=[1];a[3]=4;return Array.from(a.keys())}},
 {name:"keys-tag",run:function(){var it=[1].keys();return Object.prototype.toString.call(it)}},
 {name:"keys-next",run:function(){var it=[5].keys();var a=it.next(),b=it.next();return JSON.stringify([a,b])}},
 {name:"keys-arraylike",run:function(){return Array.from(Array.prototype.keys.call({length:3}))}},
 {name:"keys-length-coercion",run:function(){return Array.from(Array.prototype.keys.call({length:"2"}))}},

 {name:"filter-basic",run:function(){return [1,2,3,4].filter(function(x){return x%2===0})}},
 {name:"filter-args",run:function(){var log=[];[9,8].filter(function(v,i,a){log.push(v+"/"+i+"/"+a.length);return true});return log.join(",")}},
 {name:"filter-thisarg",run:function(){return [1,2].filter(function(){return this.keep},{keep:true})}},
 {name:"filter-holes",run:function(){var a=[1];a[3]=4;var seen=[];a.filter(function(v,i){seen.push(i);return true});return seen.join(",")}},
 {name:"filter-result-holes",run:function(){var a=[1];a[3]=4;return a.filter(function(){return true})}},
 {name:"filter-not-callable",run:function(){return [1].filter(1)}},
 {name:"filter-nullish-receiver",run:function(){return Array.prototype.filter.call(null,function(){return true})}},
 {name:"filter-callback-throws",run:function(){return [1,2].filter(function(){throw "filter-failure"})}},
 {name:"filter-arraylike",run:function(){return Array.prototype.filter.call({length:2,0:"a",1:"b"},function(){return true})}},
 {name:"filter-grow-during",run:function(){var a=[1,2];var seen=[];a.filter(function(v){a.push(v+10);seen.push(v);return true});return seen.join(",")}},

 {name:"reduce-no-initial",run:function(){return [1,2,3].reduce(function(a,b){return a+b})}},
 {name:"reduce-initial",run:function(){return [1,2,3].reduce(function(a,b){return a+b},10)}},
 {name:"reduce-args",run:function(){var log=[];[9,8].reduce(function(a,v,i,arr){log.push(a+"|"+v+"|"+i+"|"+arr.length);return v},0);return log.join(",")}},
 {name:"reduce-empty-no-initial",run:function(){return [].reduce(function(a,b){return a+b})}},
 {name:"reduce-empty-initial",run:function(){return [].reduce(function(a,b){return a+b},5)}},
 {name:"reduce-holes",run:function(){var a=[1];a[3]=4;var seen=[];a.reduce(function(acc,v,i){seen.push(i);return acc},0);return seen.join(",")}},
 {name:"reduce-holes-no-initial",run:function(){var a=[];a[2]=7;a[5]=9;return a.reduce(function(acc,v){return acc+v})}},
 {name:"reduce-not-callable",run:function(){return [1].reduce(1)}},
 {name:"reduce-nullish-receiver",run:function(){return Array.prototype.reduce.call(null,function(){return 1})}},
 {name:"reduce-callback-throws",run:function(){return [1,2].reduce(function(){throw "reduce-failure"})}},
 {name:"reduce-arraylike",run:function(){return Array.prototype.reduce.call({length:2,0:1,1:2},function(a,b){return a+b})}},

 {name:"tofixed-default",run:function(){return (1.005).toFixed()}},
 {name:"tofixed-0",run:function(){return (1.5).toFixed(0)}},
 {name:"tofixed-0-neg",run:function(){return (-1.5).toFixed(0)}},
 {name:"tofixed-2-half",run:function(){return (1.005).toFixed(2)}},
 {name:"tofixed-2",run:function(){return (2.345).toFixed(2)}},
 {name:"tofixed-round-25",run:function(){return (2.5).toFixed(0)}},
 {name:"tofixed-round-145",run:function(){return (1.45).toFixed(1)}},
 {name:"tofixed-zero",run:function(){return (0).toFixed(3)}},
 {name:"tofixed-negzero",run:function(){return (-0).toFixed(2)}},
 {name:"tofixed-nan",run:function(){return (NaN).toFixed(2)}},
 {name:"tofixed-inf",run:function(){return (Infinity).toFixed(2)}},
 {name:"tofixed-neginf",run:function(){return (-Infinity).toFixed(2)}},
 {name:"tofixed-big",run:function(){return (1e21).toFixed(2)}},
 {name:"tofixed-just-under-big",run:function(){return (1e20).toFixed(2)}},
 {name:"tofixed-100",run:function(){return (1.1).toFixed(100)}},
 {name:"tofixed-101",run:function(){return (1.1).toFixed(101)}},
 {name:"tofixed-negative-digits",run:function(){return (1.1).toFixed(-1)}},
 {name:"tofixed-undefined-digits",run:function(){return (1.1).toFixed(undefined)}},
 {name:"tofixed-string-digits",run:function(){return (1.1).toFixed("2")}},
 {name:"tofixed-on-string",run:function(){return Number.prototype.toFixed.call("1.5",1)}},
 {name:"tofixed-on-boxed",run:function(){return new Number(1.5).toFixed(1)}},
 {name:"tofixed-small",run:function(){return (1e-7).toFixed(3)}},
 {name:"tofixed-precision",run:function(){return (1234.5678).toFixed(3)}}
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
if(typeof __protoReport==="function")__protoReport(report);else console.log(JSON.stringify(report));})();`

func liveProtoExtraProbes(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-proto-extra.js")
	if err := os.WriteFile(script, []byte(liveProtoExtraHarness), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	nodeOut, err := exec.CommandContext(ctx, "node", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("original Node prototype extras: %w: %s", err, nodeOut)
	}
	if !json.Valid(nodeOut) {
		return fmt.Errorf("prototype extras probe emitted invalid JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), nodeOut, 0600); err != nil {
		return err
	}
	gojaOut, err := runGojaReference(liveProtoExtraHarness)
	if err != nil {
		return fmt.Errorf("original goja prototype extras: %w", err)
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
	if err = writeJSON("vm/testdata/liveprotoextra-original.json", map[string]any{
		"baseline": "node", "node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"engine_differences": differences, "results": nodeCases,
	}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"script_sha256": digest([]byte(liveProtoExtraHarness)),
		"node_sha256":   digest(nodeOut), "goja_sha256": digest(gojaOut),
		"cases": len(nodeCases), "engine_differences": len(differences),
		"limitation": "Array.prototype.keys/filter/reduce and Number.prototype.toFixed over a fixed case matrix.",
	})
}
