package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type primitiveWire struct {
	Kind    string
	Bits    string
	Units   []uint16
	Boolean bool
}

func (w primitiveWire) value() (vm.Value, error) {
	switch w.Kind {
	case "undefined":
		return vm.Undefined(), nil
	case "null":
		return vm.Null(), nil
	case "boolean":
		return vm.Bool(w.Boolean), nil
	case "string":
		return vm.String(vm.UTF16String(w.Units)), nil
	case "number":
		bits, err := strconv.ParseUint(w.Bits, 16, 64)
		return vm.Number(math.Float64frombits(bits)), err
	}
	return vm.Value{}, fmt.Errorf("unsupported primitive wire kind %q", w.Kind)
}

func livePrimitives(reference, out, compare string) error {
	return livePrimitiveRun(reference, out, compare, false, true)
}

// Probe candidates before expanding the production compiler. The original
// functions execute unchanged; candidate descriptors only select input shapes.
func livePrimitiveRun(reference, out, compare string, candidates, verify bool) error {
	b, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	var oracle struct {
		Handlers []struct {
			Opcode int
			Source string
		}
	}
	if err = json.Unmarshal(b, &oracle); err != nil {
		return err
	}
	values := []vm.Value{vm.Undefined(), vm.Null(), vm.Bool(false), vm.Bool(true), vm.Number(0), vm.Number(math.Copysign(0, -1)), vm.Number(1), vm.Number(-7), vm.Number(31), vm.Number(32), vm.Number(4294967295), vm.Number(math.Ldexp(1, 63) + 2048), vm.Number(math.NaN()), vm.Number(math.Inf(1)), vm.Number(math.Inf(-1)), vm.String(""), vm.String("9"), vm.String("a"), vm.String("é"), vm.String("😀"), vm.String(vm.UTF16String([]uint16{0xd800}))}
	type caseData struct {
		Opcode int
		Args   []vm.Value
		Plan   vm.LivePrimitivePlan
	}
	cases := []caseData{}
	var js strings.Builder
	js.WriteString(`(function(){var pool={},results=[];function wire(v){if(v===null)return {kind:"null"};var k=typeof v;if(k==="number"){var b=new ArrayBuffer(8),d=new DataView(b);d.setFloat64(0,v,false);var h="";for(var i=0;i<8;i++)h+=d.getUint8(i).toString(16).padStart(2,"0");return {kind:k,bits:h}}if(k==="string"){var a=[];for(var i=0;i<v.length;i++)a.push(v.charCodeAt(i));return {kind:k,units:a}}if(k==="boolean")return {kind:k,boolean:v};return {kind:k}}function probe(id,op,args){var index=0,reads=[],fn=pool[op],result;function tagged(){reads.push("value");return args[index++]}function raw(){reads.push("register");return args[index++]}function store(n,v){reads.push("destination");result=v}try{fn({},tagged,store,null,null,[null,null,null,null,null,raw]);results.push({id:id,opcode:op,reads:reads,result:wire(result)})}catch(e){results.push({id:id,opcode:op,error:String(e),reads:reads})}}`)
	for _, h := range oracle.Handlers {
		plan, ok := vm.CompileLivePrimitive(h.Source)
		if !ok && candidates {
			switch h.Source {
			case "function(n,e,a,v,i,o){var r=o[5];a(n,e(n)-r(n))}":
				plan = vm.LivePrimitivePlan{Operator: "-", Reads: []string{"value", "register"}}
				ok = true
			case "function(n,e,a,v,i,o){a(n,e(n)-e(n))}":
				plan = vm.LivePrimitivePlan{Operator: "-", Reads: []string{"value", "value"}}
				ok = true
			case "function(n,e,a,v,i,o){var r=o[5];a(n,r(n)-r(n))}":
				plan = vm.LivePrimitivePlan{Operator: "-", Reads: []string{"register", "register"}}
				ok = true
			case "function(n,e,a,v,i,o){var r=o[5];a(n,r(n)-e(n))}":
				plan = vm.LivePrimitivePlan{Operator: "-", Reads: []string{"register", "value"}}
				ok = true
			case "function(n,e,a,v,i,o){var v=\"safeEval\";a(n,v+e(n)+e(n)+e(n))}":
				plan = vm.LivePrimitivePlan{Operator: "safeEval", Reads: []string{"value", "value", "value"}}
				ok = true
			}
		}
		if !ok {
			continue
		}
		fmt.Fprintf(&js, "pool[%d]=(%s);\n", h.Opcode, h.Source)
		for i, a := range values {
			for j, b := range values {
				if len(plan.Reads) == 1 && j > 0 {
					continue
				}
				args := []vm.Value{a}
				if len(plan.Reads) >= 2 {
					args = append(args, b)
				}
				if len(plan.Reads) == 4 {
					args = append(args, values[(i+j)%len(values)], values[(i*3+j*5)%len(values)])
				}
				if len(plan.Reads) == 3 {
					args = append(args, values[(i+j)%len(values)])
				}
				id := len(cases)
				cases = append(cases, caseData{h.Opcode, args, plan})
				parts := []string{}
				for _, v := range args {
					parts = append(parts, v.Source())
				}
				fmt.Fprintf(&js, "probe(%d,%d,[%s]);\n", id, h.Opcode, strings.Join(parts, ","))
			}
		}
	}
	js.WriteString(`console.log(JSON.stringify({results:results}));})();`)
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	path := filepath.Join(out, "original-primitives.js")
	if err = os.WriteFile(path, []byte(js.String()), 0600); err != nil {
		return err
	}
	var result []byte
	if compare != "" {
		result, err = os.ReadFile(compare)
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		result, err = exec.CommandContext(ctx, "node", path).Output()
	}
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "original-results.json"), result, 0600); err != nil {
		return err
	}
	var report struct {
		Results []struct {
			ID, Opcode int
			Reads      []string
			Result     primitiveWire
			Error      string
		}
	}
	if err = json.Unmarshal(result, &report); err != nil {
		return err
	}
	issues := []string{}
	observed := map[int]bool{}
	if len(report.Results) != len(cases) {
		issues = append(issues, fmt.Sprintf("original result count %d; expected %d", len(report.Results), len(cases)))
	}
	for i, r := range report.Results {
		if i >= len(cases) {
			break
		}
		c := cases[i]
		if r.ID != i || r.Opcode != c.Opcode || r.Error != "" {
			issues = append(issues, fmt.Sprintf("case %d identity/error mismatch: %s", i, r.Error))
			continue
		}
		want, err := r.Result.value()
		if err != nil {
			return err
		}
		readKinds := append(append([]string{}, c.Plan.Reads...), "destination")
		if strings.Join(r.Reads, ",") != strings.Join(readKinds, ",") {
			issues = append(issues, fmt.Sprintf("case %d unexpected original reader order", i))
		}
		if verify {
			got, err := c.Plan.Evaluate(c.Args)
			if err != nil || !vm.SameValue(want, got) {
				issues = append(issues, fmt.Sprintf("case %d op %d got %s (%v), original %s; reader order %v", i, r.Opcode, got.Source(), err, want.Source(), r.Reads))
			}
		}
		observed[r.Opcode] = true
	}
	if err = writeJSON(filepath.Join(out, "verification.json"), map[string]any{"reference_sha256": digest(b), "script_sha256": digest([]byte(js.String())), "results_sha256": digest(result), "cases": len(cases), "observed_handlers": len(observed), "go_comparison_performed": verify, "issues": issues, "limitation": "Exact handler sources, primitive-only inputs and controlled helper readers. Does not execute object coercion, browser APIs or the full application."}); err != nil {
		return err
	}
	if len(issues) > 0 {
		return fmt.Errorf("%d primitive differential mismatches", len(issues))
	}
	return nil
}
