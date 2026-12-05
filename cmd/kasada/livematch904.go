package main

// String.prototype.match and RegExp.prototype[@@match]. The 904 program reads
// the timezone name out of Date.prototype.toString with a match, so the realm
// needs them. These probes record what the ORIGINAL engines do, including the
// global-flag array form, lastIndex handling and abrupt completions.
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

const liveMatchHarness = `(function(){
var results=[];
function wire(v){
 if(v===null)return {kind:"null"};
 var t=typeof v;
 if(t==="string")return {kind:"string",text:v};
 if(t==="number")return {kind:"number",number:String(v)};
 if(t==="boolean")return {kind:"boolean",boolean:v};
 if(t==="undefined")return {kind:"undefined"};
 if(Array.isArray(v))return {kind:"array",length:v.length,items:v.map(function(x){return x===undefined?null:String(x)}),
   index:v.index,input:v.input===undefined?null:String(v.input),groups:v.groups===undefined?"undefined":("object:"+Object.keys(v.groups).join(","))};
 return {kind:t}}
var cases=[
 {name:"zone-name",run:function(){return "Mon Oct 19 2026 14:04:01 GMT+0000 (Coordinated Universal Time)".match(/\((.*)\)/)}},
 {name:"simple",run:function(){return "abc".match(/b/)}},
 {name:"miss",run:function(){return "abc".match(/z/)}},
 {name:"global",run:function(){return "aXbXc".match(/X/g)}},
 {name:"global-miss",run:function(){return "abc".match(/X/g)}},
 {name:"global-empty-pattern",run:function(){return "ab".match(/(?:)/g)}},
 {name:"groups",run:function(){return "2026-10-19".match(/(\d+)-(\d+)-(\d+)/)}},
 {name:"named-groups",run:function(){return "k=v".match(/(?<key>\w+)=(?<val>\w+)/)}},
 {name:"string-arg",run:function(){return "a.c".match(".")}},
 {name:"no-arg",run:function(){return "abc".match()}},
 {name:"null-arg",run:function(){return "abc".match(null)}},
 {name:"undefined-arg",run:function(){return "abc".match(undefined)}},
 {name:"lastindex-global",run:function(){var rx=/a/g;rx.lastIndex=2;var m="aaa".match(rx);return {last:rx.lastIndex,count:m?m.length:null}}},
 {name:"lastindex-nonglobal",run:function(){var rx=/a/;rx.lastIndex=2;var m="aaa".match(rx);return {last:rx.lastIndex,index:m?m.index:null}}},
 {name:"sticky",run:function(){var rx=/b/y;rx.lastIndex=1;var m="abc".match(rx);return {last:rx.lastIndex,index:m?m.index:null}}},
 {name:"nullish-receiver",run:function(){return String.prototype.match.call(null,/a/)}},
 {name:"symbol-arg",run:function(){return "abc".match(Symbol("x"))}},
 {name:"custom-match",run:function(){var o={};o[Symbol.match]=function(s){return "custom:"+s};return "abc".match(o)}},
 {name:"custom-match-throws",run:function(){var o={};o[Symbol.match]=function(){throw "match-failure"};return "abc".match(o)}},
 {name:"custom-exec",run:function(){var rx=/a/;rx.exec=function(){return {index:7,0:"z"}};return "abc".match(rx)}},
 {name:"number-receiver",run:function(){return String.prototype.match.call(1234,/3/)}},
 {name:"regexp-proto-match-nonobject",run:function(){return RegExp.prototype[Symbol.match].call("x","abc")}},
 {name:"length-and-name",run:function(){return String.prototype.match.length+":"+String.prototype.match.name+":"+typeof RegExp.prototype[Symbol.match]}}
];
for (var c of cases) {
  var out={name:c.name,result:null,error:""};
  try{
    var got=c.run();
    if(got&&typeof got==="object"&&!Array.isArray(got)&&!("index" in got)&&!("length" in got)) out.result={kind:"record",record:got};
    else out.result=wire(got);
  }catch(e){out.error=(e&&e.name)?("error:"+e.name):(typeof e+":"+String(e))}
  results.push(out);
}
var report={runtime:typeof Frida!=="undefined"?"frida-qjs":"node",results:results};
if(typeof __matchReport==="function")__matchReport(report);else console.log(JSON.stringify(report));})();`

func liveMatchProbes(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-match.js")
	if err := os.WriteFile(script, []byte(liveMatchHarness), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	nodeOut, err := exec.CommandContext(ctx, "node", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("original Node match: %w: %s", err, nodeOut)
	}
	if !json.Valid(nodeOut) {
		return fmt.Errorf("match probe emitted invalid JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), nodeOut, 0600); err != nil {
		return err
	}
	gojaOut, err := runGojaReference(liveMatchHarness)
	if err != nil {
		return fmt.Errorf("original goja match: %w", err)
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
	if err = writeJSON("vm/testdata/livematch-original.json", map[string]any{
		"baseline": "node", "node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"engine_differences": differences, "results": nodeCases,
	}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"script_sha256": digest([]byte(liveMatchHarness)),
		"node_sha256":   digest(nodeOut), "goja_sha256": digest(gojaOut),
		"cases": len(nodeCases), "engine_differences": len(differences),
		"limitation": "String.prototype.match and RegExp.prototype/@@match over a fixed case matrix.",
	})
}
