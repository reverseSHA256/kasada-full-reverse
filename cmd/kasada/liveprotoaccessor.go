package main

// The 904 program walks prototypes with __proto__ and then inspects native
// getters with Object.getOwnPropertyDescriptor — an anti-spoofing check. The Go
// realm had no Object.prototype.__proto__ accessor, so the walk returned
// undefined. These probes record the ORIGINAL behaviour and descriptor shape.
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

const liveProtoAccessorHarness = `(function(){
var results=[];
function wire(v){
 if(v===null)return {kind:"null"};
 var t=typeof v;
 if(t==="string")return {kind:"string",text:v};
 if(t==="number")return {kind:"number",text:String(v)};
 if(t==="boolean")return {kind:"boolean",boolean:v};
 if(t==="undefined")return {kind:"undefined"};
 if(t==="object"||t==="function")return {kind:t,tag:Object.prototype.toString.call(v)};
 return {kind:t}}
var cases=[
 {name:"descriptor",run:function(){var d=Object.getOwnPropertyDescriptor(Object.prototype,"__proto__");
   return {present:d!==undefined,accessor:d?!("value" in d):null,hasGet:d?typeof d.get==="function":null,
     hasSet:d?typeof d.set==="function":null,enumerable:d?d.enumerable:null,configurable:d?d.configurable:null,
     getName:d&&d.get?d.get.name:null,getLength:d&&d.get?d.get.length:null,
     setName:d&&d.set?d.set.name:null,setLength:d&&d.set?d.set.length:null}}},
 {name:"object-proto",run:function(){return ({}).__proto__===Object.prototype}},
 {name:"array-proto",run:function(){return [].__proto__===Array.prototype}},
 {name:"function-proto",run:function(){return (function(){}).__proto__===Function.prototype}},
 {name:"object-prototype-proto",run:function(){return Object.prototype.__proto__}},
 {name:"null-prototype",run:function(){return Object.create(null).__proto__}},
 {name:"nested-proto",run:function(){var a={};var b=Object.create(a);return b.__proto__===a}},
 {name:"number-receiver",run:function(){return (5).__proto__===Number.prototype}},
 {name:"string-receiver",run:function(){return "x".__proto__===String.prototype}},
 {name:"boolean-receiver",run:function(){return true.__proto__===Boolean.prototype}},
 {name:"undefined-receiver",run:function(){var u;return u.__proto__}},
 {name:"null-receiver",run:function(){return (null).__proto__}},
 {name:"get-via-reflect",run:function(){var d=Object.getOwnPropertyDescriptor(Object.prototype,"__proto__");return d.get.call({})===Object.prototype}},
 {name:"get-on-undefined-via-call",run:function(){var d=Object.getOwnPropertyDescriptor(Object.prototype,"__proto__");return d.get.call(undefined)}},
 {name:"set-to-object",run:function(){var a={tag:1};var o={};o.__proto__=a;return o.tag}},
 {name:"set-to-null",run:function(){var o={};o.__proto__=null;return Object.getPrototypeOf(o)}},
 {name:"set-to-primitive-ignored",run:function(){var o={};o.__proto__=5;return Object.getPrototypeOf(o)===Object.prototype}},
 {name:"set-cyclic",run:function(){"use strict";var a={};var b=Object.create(a);a.__proto__=b;return "no-throw"}},
 {name:"set-on-frozen",run:function(){"use strict";var o=Object.freeze({});o.__proto__={x:1};return "no-throw"}},
 {name:"descriptor-of-proto-on-instance",run:function(){return Object.getOwnPropertyDescriptor({},"__proto__")}},
 {name:"navigator-style-getter",run:function(){var base={};Object.defineProperty(base,"languages",{get:function(){return ["en"]},enumerable:true,configurable:true});
   var inst=Object.create(base);var d=Object.getOwnPropertyDescriptor(inst.__proto__,"languages");
   return {found:d!==undefined,hasGet:d?typeof d.get==="function":null,getNative:d&&d.get?Function.prototype.toString.call(d.get).indexOf("native code")>=0:null}}},
 {name:"descriptor-missing-property",run:function(){var d=Object.getOwnPropertyDescriptor({},"nope");return d}},
 {name:"descriptor-undefined-target",run:function(){return Object.getOwnPropertyDescriptor(undefined,"x")}}
];
for (var c of cases) {
  var out={name:c.name,result:null,error:""};
  try{
    var got=c.run();
    if(got&&typeof got==="object"&&Object.getPrototypeOf(got)===Object.prototype) out.result={kind:"record",record:got};
    else out.result=wire(got);
  }catch(e){out.error=(e&&e.name)?("error:"+e.name+":"+e.message):(typeof e+":"+String(e))}
  results.push(out);
}
var report={runtime:typeof Frida!=="undefined"?"frida-qjs":"node",results:results};
if(typeof __protoAccessorReport==="function")__protoAccessorReport(report);else console.log(JSON.stringify(report));})();`

func liveProtoAccessorProbes(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-proto-accessor.js")
	if err := os.WriteFile(script, []byte(liveProtoAccessorHarness), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	nodeOut, err := exec.CommandContext(ctx, "node", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("original Node __proto__ accessor: %w: %s", err, nodeOut)
	}
	if !json.Valid(nodeOut) {
		return fmt.Errorf("__proto__ accessor probe emitted invalid JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), nodeOut, 0600); err != nil {
		return err
	}
	gojaOut, err := runGojaReference(liveProtoAccessorHarness)
	if err != nil {
		return fmt.Errorf("original goja __proto__ accessor: %w", err)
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
	if err = writeJSON("vm/testdata/liveprotoaccessor-original.json", map[string]any{
		"baseline": "node", "node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"engine_differences": differences, "results": nodeCases,
	}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"script_sha256": digest([]byte(liveProtoAccessorHarness)),
		"node_sha256":   digest(nodeOut), "goja_sha256": digest(gojaOut),
		"cases": len(nodeCases), "engine_differences": len(differences),
		"limitation": "Object.prototype.__proto__ get/set and the descriptor shape the program inspects; not full prototype-chain mutation semantics.",
	})
}
