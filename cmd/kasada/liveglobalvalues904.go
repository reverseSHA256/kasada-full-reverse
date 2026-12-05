package main

// The 904 program reads global NaN and tests it with x !== x. The Go core realm
// had no such property, so the check flipped. These probes record what the
// ORIGINAL engines actually expose for the three global value properties,
// including their descriptors, so the Go realm reproduces them rather than
// assuming the specification.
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

const liveGlobalValueProbe = `(function(){
var results=[];
for (var name of ["NaN","Infinity","undefined"]) {
  var d=Object.getOwnPropertyDescriptor(globalThis,name);
  var v=globalThis[name];
  results.push({
    name:name,
    present:d!==undefined,
    writable:d?!!d.writable:null,
    enumerable:d?!!d.enumerable:null,
    configurable:d?!!d.configurable:null,
    has_getter:d?typeof d.get==="function":null,
    kind:typeof v,
    text:String(v),
    self_inequality:v!==v,
    number_bits:typeof v==="number"?(function(x){var b=new DataView(new ArrayBuffer(8));b.setFloat64(0,x);var s="";for(var i=0;i<8;i++){var h=b.getUint8(i).toString(16);s+=h.length<2?"0"+h:h}return s})(v):null
  });
}
var report={runtime:typeof Frida!=="undefined"?"frida-qjs":"node",results:results};
if(typeof __globalValueReport==="function")__globalValueReport(report);else console.log(JSON.stringify(report));})();`

func liveGlobalValueProbes(out string) error {
	if err := os.MkdirAll(out, 0700); err != nil {
		return err
	}
	script := filepath.Join(out, "original-global-values.js")
	if err := os.WriteFile(script, []byte(liveGlobalValueProbe), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	nodeOut, err := exec.CommandContext(ctx, "node", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("original Node global values: %w: %s", err, nodeOut)
	}
	if !json.Valid(nodeOut) {
		return fmt.Errorf("global value probe emitted invalid JSON")
	}
	if err = os.WriteFile(filepath.Join(out, "node.json"), nodeOut, 0600); err != nil {
		return err
	}
	gojaOut, err := runGojaReference(liveGlobalValueProbe)
	if err != nil {
		return fmt.Errorf("original goja global values: %w", err)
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
				differences = append(differences, map[string]any{"engine": engine, "name": name, "node": baseline, "observed": byName[name]})
			}
		}
	}
	if err = writeJSON("vm/testdata/liveglobalvalues-original.json", map[string]any{
		"baseline": "node", "node_sha256": digest(nodeOut), "goja_sha256": digest(gojaOut),
		"engine_differences": differences, "results": nodeCases,
	}); err != nil {
		return err
	}
	return writeJSON(filepath.Join(out, "manifest.json"), map[string]any{
		"script_sha256": digest([]byte(liveGlobalValueProbe)),
		"node_sha256":   digest(nodeOut), "goja_sha256": digest(gojaOut),
		"names": []string{"NaN", "Infinity", "undefined"}, "engine_differences": len(differences),
		"limitation": "Descriptors and values of three global value properties only; not a full global inventory.",
	})
}
