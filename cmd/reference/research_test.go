package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// These are the original-code counterexamples that motivated the Go
// decompiler changes. Compare observable results, not output templates.
func TestDecompileMatchesObservedEffects(t *testing.T) {
	image, err := vm.Load("../../source")
	if err != nil {
		t.Fatal(err)
	}
	var reference bytes.Buffer
	if err = frames(image, "../../source", &reference); err != nil {
		t.Fatal(err)
	}
	raw, err := runGoja(reference.String())
	if err != nil {
		t.Fatal(err)
	}
	var oracle struct {
		Cases []struct {
			Name   string
			Before map[string]string
			Events []string
		}
	}
	if err = json.Unmarshal([]byte(raw), &oracle); err != nil {
		t.Fatal(err)
	}
	observations := map[string]struct {
		Before map[string]string
		Events []string
	}{}
	for _, c := range oracle.Cases {
		observations[c.Name] = struct {
			Before map[string]string
			Events []string
		}{c.Before, c.Events}
	}
	cases, err := researchCases()
	if err != nil {
		t.Fatal(err)
	}
	setup := map[string]string{
		"object_primitive_hints":                `R5=makeFixture("primitiveHints");R6={x:9};`,
		"object_number_conversion_fallback":     `R5=makeFixture("primitiveFallback");`,
		"global_and_object_getter_read_order":   `R5=makeFixture("getter");makeFixture("globalGetter");`,
		"scope_lookup_before_local_declaration": `var scope_chain={get:function(slot){return {1:42}[slot]}};`,
		"call_argument_array_prototype_setter":  `R5=Math.abs;makeFixture("arrayPrototypeSetter");`,
		"call_argument_array_constructor":       `R5=Math.abs;makeFixture("arrayConstructor");`,
		"property_function_called_unbound":      `R5=makeFixture("unboundMethod");`,
		"try_state_slot_read_after_restore":     `var scope=[],scope_chain={get:function(slot){return scope[slot]}},try_state={save:function(){return {}},restore:function(saved){scope[1]=undefined}};`,
	}
	for _, c := range cases {
		init, ok := setup[c.Name]
		if !ok {
			continue
		}
		t.Run(c.Name, func(t *testing.T) {
			img := image.WithProgram(vm.Program{Ints: c.Words, StringTable: ptr(frameTable)})
			ins, err := img.Disassemble(0, len(c.Words))
			if err != nil {
				t.Fatal(err)
			}
			code := vm.Decompile(ins, vm.RecoverFunctions(ins))
			// The chosen samples have no goto. halt is a harmless identifier;
			// I.o exposes the argument-array identity to the same reference fixture.
			prefix := `var events=[],cleanups=[],O={},GL=globalThis,window=O,halt;var I={o:[]};var R5,R6,R7,R8,R9,R10,R11,R12,R13;Object.defineProperty(I.o,"9",{get:function(){return R9}});`
			result := `console.log(JSON.stringify({value:String(R10),values:Array.isArray(R10)?R10.map(String):[],events:events}));`
			output, err := runGoja(prefix + researchFixtures + init + code + `;try{main()}finally{for(var i=cleanups.length-1;i>=0;i--)cleanups[i]()};` + result)
			if err != nil {
				t.Fatalf("cannot evaluate controlled lift: %v\n%s", err, code)
			}
			var got struct {
				Value          string
				Values, Events []string
			}
			if err = json.Unmarshal([]byte(output), &got); err != nil {
				t.Fatal(err)
			}
			want := observations[c.Name]
			if len(got.Events) != len(want.Events) {
				t.Fatalf("effects changed: got %v want %v\n%s", got.Events, want.Events, code)
			}
			for j, e := range want.Events {
				if got.Events[j] != e {
					t.Fatalf("effects reordered: got %v want %v\n%s", got.Events, want.Events, code)
				}
			}
			if c.Name == "scope_lookup_before_local_declaration" {
				if len(got.Values) != 2 || got.Values[0] != want.Before["R10.0"] || got.Values[1] != want.Before["R10.1"] {
					t.Fatalf("scope result=%v want [%s,%s]", got.Values, want.Before["R10.0"], want.Before["R10.1"])
				}
			} else if got.Value != want.Before["R10"] {
				t.Fatalf("result=%s want %s", got.Value, want.Before["R10"])
			}
		})
	}
}
