package main

// String.prototype.search and RegExp.prototype[@@search] are the last realm
// builtins the bounded 904 trace reaches that the Go realm lacked. These probes
// record what the ORIGINAL engines do, including lastIndex handling, @@search
// dispatch and abrupt completions.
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

const liveSearchHarness = `(function(){
var results=[];
function wire(v){var t=typeof v;if(t==="number")return {kind:"number",number:String(v)};if(t==="string")return {kind:"string",text:v};if(t==="boolean")return {kind:"boolean",boolean:v};if(t==="undefined")return {kind:"undefined"};if(v===null)return {kind:"null"};return {kind:t}}
var cases=[
 {name:"regexp-hit",run:function(){var rx=/c/;return {result:"cXdcym".search(rx),last:rx.lastIndex}}},
 {name:"regexp-miss",run:function(){var rx=/z/;return {result:"abc".search(rx),last:rx.lastIndex}}},
 {name:"regexp-global-lastindex",run:function(){var rx=/a/g;rx.lastIndex=2;return {result:"aaa".search(rx),last:rx.lastIndex}}},
 {name:"regexp-sticky",run:function(){var rx=/b/y;rx.lastIndex=1;return {result:"abc".search(rx),last:rx.lastIndex}}},
 {name:"string-arg",run:function(){return {result:"cXdcym".search("c")}}},
 {name:"string-arg-regexp-syntax",run:function(){return {result:"a.c".search(".")}}},
 {name:"no-arg",run:function(){return {result:"abc".search()}}},
 {name:"null-arg",run:function(){return {result:"abc".search(null)}}},
 {name:"empty-receiver",run:function(){return {result:"".search(/(?:)/)}}},
 {name:"empty-pattern",run:function(){return {result:"abc".search(new RegExp(""))}}},
 {name:"number-receiver",run:function(){return {result:String.prototype.search.call(1234,/3/)}}},
 {name:"nullish-receiver",run:function(){return {result:String.prototype.search.call(null,/a/)}}},
 {name:"symbol-arg",run:function(){return {result:"abc".search(Symbol("x"))}}},
 {name:"custom-search",run:function(){var o={};o[Symbol.search]=function(s){return "custom:"+s};return {result:"abc".search(o)}}},
 {name:"custom-search-throws",run:function(){var o={};o[Symbol.search]=function(){throw "search-failure"};return {result:"abc".search(o)}}},
 {name:"custom-exec",run:function(){var rx=/a/;rx.exec=function(){return {index:7}};return {result:"abc".search(rx),last:rx.lastIndex}}},
 {name:"custom-exec-null",run:function(){var rx=/a/;rx.exec=function(){return null};return {result:"abc".search(rx),last:rx.lastIndex}}},
 {name:"regexp-proto-search-direct",run:function(){var rx=/b/;return {result:rx[Symbol.search]("abc"),last:rx.lastIndex}}},
 {name:"regexp-proto-search-nonobject",run:function(){return {result:RegExp.prototype[Symbol.search].call("notregexp","abc")}}},
 {name:"length-and-name",run:function(){return {result:String.prototype.search.length+":"+String.prototype.search.name+":"+typeof RegExp.prototype[Symbol.search]}}}
];
for (var c of cases) {
  var out={name:c.name,result:null,last:null,error:""};
  try{var got=c.run();out.result=wire(got.result);if("last" in got)out.last=wire(got.last)}
  catch(e){out.error=(e&&e.name)?("error:"+e.name):(typeof e+":"+String(e))}
  results.push(out);
}
var report={runtime:typeof Frida!=="undefined"?"frida-qjs":"node",results:results};
if(typeof __searchReport==="function")__searchReport(report);else console.log(JSON.stringify(report));})();`

func liveSearchProbes(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-search.js")
	if err := os.WriteFile(script, []byte(liveSearchHarness), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	nodeOut, err := exec.CommandContext(ctx, "node", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("original Node search: %w: %s", err, nodeOut)
	}
	if !json.Valid(nodeOut) {
		return fmt.Errorf("search probe emitted invalid JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), nodeOut, 0600); err != nil {
		return err
	}
	gojaOut, err := runGojaReference(liveSearchHarness)
	if err != nil {
		return fmt.Errorf("original goja search: %w", err)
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
	if err = writeJSON("vm/testdata/livesearch-original.json", map[string]any{
		"baseline": "node", "node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"engine_differences": differences, "results": nodeCases,
	}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"script_sha256": digest([]byte(liveSearchHarness)),
		"node_sha256":   digest(nodeOut), "goja_sha256": digest(gojaOut),
		"cases": len(nodeCases), "engine_differences": len(differences),
		"limitation": "String.prototype.search and RegExp.prototype[@@search] over a fixed case matrix; not the full RegExp surface.",
	})
}
