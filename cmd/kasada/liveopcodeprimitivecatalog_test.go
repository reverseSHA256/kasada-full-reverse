package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/dop251/goja"
	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type opcodePrimitiveObservation struct {
	Events []string `json:"events"`
	Output string   `json:"output"`
	Thrown string   `json:"thrown"`
}

type opcodePrimitiveObject struct {
	get func(vm.LiveValue) (vm.LiveValue, error)
}

func (o *opcodePrimitiveObject) Get(k vm.LiveValue) (vm.LiveValue, error) { return o.get(k) }
func (o *opcodePrimitiveObject) Set(vm.LiveValue, vm.LiveValue) error {
	return fmt.Errorf("unexpected set")
}
func (o *opcodePrimitiveObject) Has(vm.LiveValue) (bool, error) {
	return false, fmt.Errorf("unexpected has")
}

type opcodePrimitiveFunction struct {
	opcodePrimitiveObject
	call func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error)
}

func (f *opcodePrimitiveFunction) Call(r vm.LiveValue, a []vm.LiveValue) (vm.LiveValue, error) {
	return f.call(r, a)
}

func opcodePrimitiveGo(source, mode string, fault int) opcodePrimitiveObservation {
	result := opcodePrimitiveObservation{Events: []string{}}
	steps, pos, mutation := 0, 0, 0
	event := func(s string) error {
		result.Events = append(result.Events, s)
		steps++
		if steps == fault {
			return &vm.LiveThrown{Value: vm.LivePrimitive(vm.String("effect-fault"))}
		}
		return nil
	}
	values := []float64{1024, 3, 1, 4}
	makeValue := func(index int) vm.LiveValue {
		if mode == "numbers" {
			return vm.LivePrimitive(vm.Number(values[index]))
		}
		if mode == "strings" {
			return vm.LivePrimitive(vm.String(fmt.Sprint(values[index])))
		}
		if mode == "nullish" {
			if index%2 == 0 {
				return vm.LivePrimitive(vm.Null())
			}
			return vm.LivePrimitive(vm.Undefined())
		}
		if mode == "edges" {
			return vm.LivePrimitive(vm.Number([]float64{-4294967297, 33, -1, 31}[index]))
		}
		obj := &opcodePrimitiveObject{}
		obj.get = func(key vm.LiveValue) (vm.LiveValue, error) {
			if key.Symbol != vm.LiveToPrimitiveKey().Symbol {
				return vm.LivePrimitive(vm.Undefined()), nil
			}
			if err := event(fmt.Sprintf("get:%d:@@toPrimitive", index)); err != nil {
				return vm.LiveValue{}, err
			}
			return vm.LiveValue{Object: &opcodePrimitiveFunction{call: func(receiver vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
				if receiver.Object != obj {
					return vm.LiveValue{}, fmt.Errorf("conversion receiver mismatch")
				}
				if err := event(fmt.Sprintf("coerce:%d:%s", index, args[0].Primitive.Str)); err != nil {
					return vm.LiveValue{}, err
				}
				if mode == "mutate" {
					mutation++
				}
				value := values[index] + float64(mutation)
				if mode == "object-strings" {
					return vm.LivePrimitive(vm.String(fmt.Sprint(value))), nil
				}
				return vm.LivePrimitive(vm.Number(value)), nil
			}}}, nil
		}
		return vm.LiveValue{Object: obj}
	}
	plan, ok := vm.CompileLivePrimitive(source)
	if !ok {
		panic("non-primitive source")
	}
	err := plan.Execute(vm.LiveHandlerIO{
		Read: func(kind string) (vm.LiveValue, error) {
			if err := event(fmt.Sprintf("read:%s:%d", kind, pos)); err != nil {
				return vm.LiveValue{}, err
			}
			v := makeValue(pos)
			pos++
			return v, nil
		},
		Store: func(value vm.LiveValue) error {
			if err := event("store"); err != nil {
				return err
			}
			result.Output = opcodePrimitiveWire(value.Primitive)
			return nil
		},
	})
	if err != nil {
		if thrown, ok := err.(*vm.LiveThrown); ok {
			result.Thrown = opcodePrimitiveWire(thrown.Value.Primitive)
		} else {
			result.Thrown = "Go error:" + err.Error()
		}
	}
	return result
}

func opcodePrimitiveWire(value vm.Value) string {
	switch value.Kind {
	case vm.KindUndefined:
		return "undefined"
	case vm.KindNull:
		return "null"
	case vm.KindString:
		return "string:" + value.Str
	case vm.KindBoolean:
		return "boolean:" + value.Source()
	case vm.KindNumber:
		return "number:" + value.Source()
	}
	panic("unsupported primitive wire")
}

const opcodePrimitiveOriginalObserve = `
function observe(handler,mode,fault){
 var events=[],output="",thrown="",steps=0,pos=0,mutation=0,values=[1024,3,1,4];
 function event(s){events.push(s);if(++steps===fault)throw "effect-fault"}
 function wire(v){if(v===undefined)return "undefined";if(v===null)return "null";return typeof v+":"+(Object.is(v,-0)?"-0":String(v))}
 function value(i){
  if(mode==="numbers")return values[i];if(mode==="strings")return String(values[i]);
  if(mode==="nullish")return i%2===0?null:undefined;
  if(mode==="edges")return [-4294967297,33,-1,31][i];
  var obj={};Object.defineProperty(obj,Symbol.toPrimitive,{get:function(){event("get:"+i+":@@toPrimitive");return function(hint){if(this!==obj)throw "receiver-mismatch";event("coerce:"+i+":"+hint);if(mode==="mutate")mutation++;var v=values[i]+mutation;return mode==="object-strings"?String(v):v}}});return obj;
 }
 function read(kind){event("read:"+kind+":"+pos);return value(pos++)}
 try{handler({},function(){return read("value")},function(n,v){event("store");output=wire(v)},null,[],[null,null,null,null,null,function(){return read("register")}])}catch(e){thrown=wire(e)}
 return {events:events,output:output,thrown:thrown};
}
`

func TestLiveOpcodeCatalogPrimitiveOriginalExecution(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	paths, err := filepath.Glob("evidence/2026-10-22/opcode-catalog/*/opcode-map.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Skip("run live-opcode-catalog to prepare captured sources")
	}
	additional, err := filepath.Glob("evidence/2026-10-22/opcode-catalog/all-ips/*/opcode-map.json")
	if err != nil {
		t.Fatal(err)
	}
	paths = append(paths, additional...)
	sources := map[string]bool{}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var report struct{ Entries []liveOpcodeEntry }
		if err = json.Unmarshal(raw, &report); err != nil {
			t.Fatal(err)
		}
		for _, entry := range report.Entries {
			if _, ok := vm.CompileLivePrimitive(entry.Source); ok {
				sources[entry.Source] = true
			}
		}
	}
	// Original 904 slot 171 is retained explicitly alongside newer captured pools.
	sources[`function(n,e,a,v,i,o){a(n,e(n)>>e(n)^e(n)<<e(n))}`] = true
	ordered := []string{}
	for source := range sources {
		ordered = append(ordered, source)
	}
	sort.Strings(ordered)
	type comparison struct {
		Source, Mode string
		Fault        int
		Go           opcodePrimitiveObservation
	}
	cases := []comparison{}
	var script strings.Builder
	script.WriteString(opcodePrimitiveOriginalObserve)
	script.WriteString("\nvar results=[];\n")
	for _, source := range ordered {
		for _, mode := range []string{"numbers", "strings", "nullish", "edges", "objects", "object-strings", "mutate"} {
			for fault := 0; fault <= 17; fault++ {
				cases = append(cases, comparison{source, mode, fault, opcodePrimitiveGo(source, mode, fault)})
				fmt.Fprintf(&script, "results.push(observe((%s),%q,%d));\n", source, mode, fault)
			}
		}
	}
	engine := goja.New()
	value, err := engine.RunString(script.String() + "JSON.stringify(results)")
	if err != nil {
		t.Fatal(err)
	}
	check := func(raw []byte) {
		t.Helper()
		var original []opcodePrimitiveObservation
		if err := json.Unmarshal(raw, &original); err != nil {
			t.Fatal(err)
		}
		if len(original) != len(cases) {
			t.Fatal("missing original observations")
		}
		for i, want := range original {
			if !reflect.DeepEqual(cases[i].Go, want) {
				c := cases[i]
				t.Fatalf("source %s mode=%s fault=%d\nGo: %+v\noriginal: %+v", c.Source, c.Mode, c.Fault, c.Go, want)
			}
		}
	}
	check([]byte(value.String()))
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("Node is required for this original-engine comparison")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nodeScript := script.String() + "console.log(JSON.stringify(results));\n"
	cmd := exec.CommandContext(ctx, node, "-")
	cmd.Stdin = strings.NewReader(nodeScript)
	nodeRaw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	check(nodeRaw)
	if strings.TrimSpace(string(nodeRaw)) != value.String() {
		t.Fatal("Node and goja disagree")
	}
	if dir := os.Getenv("LIVE_OPCODE_PRIMITIVE_EVIDENCE"); dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for name, raw := range map[string][]byte{"originals.js": []byte(nodeScript), "node.json": nodeRaw, "goja.json": []byte(value.String())} {
			if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := writeJSON(filepath.Join(dir, "manifest.json"), map[string]any{"unique_primitive_sources": len(ordered), "cases_per_engine": len(cases), "source_files": paths, "script_sha256": digest([]byte(nodeScript)), "compared": "original full handler in Node/goja versus Go Execute: ordered reader kinds, conversion getter/hint, conversion mutations, stores, results and injected abrupt prefixes"}); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d unique primitive sources, %d cases per original engine", len(ordered), len(cases))
}
