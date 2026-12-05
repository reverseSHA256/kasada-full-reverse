package main

// Running the real 904 program in Go reveals missing realm builtins one at a
// time. These probes record what the ORIGINAL engines return for the single-
// argument Math methods the program actually reads, over a fixed input matrix
// including coercion and throwing arguments, so the Go port reproduces observed
// behaviour instead of a specification reading.
import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

// Methods the 904 program was observed to read and that the Go realm lacked.
var liveMathExtraMethods = []string{
	"clz32", "log", "acos", "acosh", "asin", "asinh", "atan", "atanh", "cbrt",
	"cos", "cosh", "exp", "expm1", "fround", "log1p", "log2", "log10",
	"sin", "sinh", "sqrt", "tan", "tanh",
}

const liveMathExtraHarness = `(function(){
var methods=METHODS, results=[];
function bits(x){var b=new DataView(new ArrayBuffer(8));b.setFloat64(0,x,false);var s="";for(var i=0;i<8;i++){var h=b.getUint8(i).toString(16);s+=h.length<2?"0"+h:h}return s}
function wire(v){var t=typeof v;if(t==="number")return {kind:"number",bits:bits(v)};if(t==="string")return {kind:"string",text:v};if(t==="boolean")return {kind:"boolean",boolean:v};if(t==="undefined")return {kind:"undefined"};if(v===null)return {kind:"null"};return {kind:t}}
var inputs=[
 {name:"nan",make:function(){return NaN}},
 {name:"+inf",make:function(){return Infinity}},
 {name:"-inf",make:function(){return -Infinity}},
 {name:"+0",make:function(){return 0}},
 {name:"-0",make:function(){return -0}},
 {name:"1",make:function(){return 1}},
 {name:"2",make:function(){return 2}},
 {name:"3",make:function(){return 3}},
 {name:"2^31-1",make:function(){return 2147483647}},
 {name:"2^31",make:function(){return 2147483648}},
 {name:"2^32-1",make:function(){return 4294967295}},
 {name:"2^32",make:function(){return 4294967296}},
 {name:"2^32+1",make:function(){return 4294967297}},
 {name:"-1",make:function(){return -1}},
 {name:"-2147483648",make:function(){return -2147483648}},
 {name:"0.5",make:function(){return 0.5}},
 {name:"1.9",make:function(){return 1.9}},
 {name:"-1.9",make:function(){return -1.9}},
 {name:"1e300",make:function(){return 1e300}},
 {name:"1e-300",make:function(){return 1e-300}},
 {name:"123456789",make:function(){return 123456789}},
 {name:"string-8",make:function(){return "8"}},
 {name:"string-empty",make:function(){return ""}},
 {name:"string-junk",make:function(){return "zz"}},
 {name:"string-hex",make:function(){return "0x10"}},
 {name:"undefined",make:function(){return undefined}},
 {name:"null",make:function(){return null}},
 {name:"true",make:function(){return true}},
 {name:"false",make:function(){return false}},
 {name:"array-empty",make:function(){return []}},
 {name:"valueof",make:function(){return {valueOf:function(){return 9}}}},
 {name:"valueof-throws",make:function(){return {valueOf:function(){throw "convert-failure"}}}},
 {name:"symbol",make:function(){return Symbol("x")}},
 {name:"no-argument",make:function(){return undefined},omit:true}
];
for (var m of methods) {
  var fn=Math[m];
  results.push({method:m,present:typeof fn==="function",length:typeof fn==="function"?fn.length:null,
    name:typeof fn==="function"?fn.name:null});
  for (var input of inputs) {
    var out={method:m,input:input.name,result:null,error:""};
    try{ out.result=wire(input.omit?Math[m]():Math[m](input.make())) }
    catch(e){ out.error=(e&&e.name)?("error:"+e.name):(typeof e+":"+String(e)) }
    results.push(out);
  }
}
var report={runtime:typeof Frida!=="undefined"?"frida-qjs":"node",results:results};
if(typeof __mathExtraReport==="function")__mathExtraReport(report);else console.log(JSON.stringify(report));})();`

func liveMathExtraProbes(out string) error {
	b, err := json.Marshal(liveMathExtraMethods)
	if err != nil {
		return err
	}
	js := strings.Replace(liveMathExtraHarness, "METHODS", string(b), 1)
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-math-extra.js")
	if err = os.WriteFile(script, []byte(js), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	nodeOut, err := exec.CommandContext(ctx, "node", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("original Node extra math: %w: %s", err, nodeOut)
	}
	if !json.Valid(nodeOut) {
		return fmt.Errorf("extra math probe emitted invalid JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), nodeOut, 0600); err != nil {
		return err
	}
	gojaOut, err := runGojaReference(js)
	if err != nil {
		return fmt.Errorf("original goja extra math: %w", err)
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
	key := func(c map[string]any) string { return fmt.Sprintf("%v/%v", c["method"], c["input"]) }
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
		byKey := map[string]map[string]any{}
		for _, c := range observed {
			byKey[key(c)] = c
		}
		for _, baseline := range nodeCases {
			if got, ok := byKey[key(baseline)]; !ok || !reflect.DeepEqual(baseline, got) {
				differences = append(differences, map[string]any{"engine": engine, "case": key(baseline),
					"node": baseline, "observed": byKey[key(baseline)]})
			}
		}
	}
	if err = writeJSON("vm/testdata/livemathextra-original.json", map[string]any{
		"baseline": "node", "methods": liveMathExtraMethods,
		"node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"engine_differences": differences, "results": nodeCases,
	}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"script_sha256": digest([]byte(js)), "node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"methods": liveMathExtraMethods, "cases": len(nodeCases), "engine_differences": len(differences),
		"limitation": "Single-argument Math methods over a fixed input matrix, including coercion and throwing arguments; not the full Math surface.",
	})
}
