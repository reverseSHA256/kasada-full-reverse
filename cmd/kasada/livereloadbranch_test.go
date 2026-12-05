package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type reloadBranchHandler struct {
	vm.LiveObject
	plan   vm.LiveHandlerPlan
	source string
	halt   bool
}

func (h *reloadBranchHandler) FunctionSource() string { return h.source }
func (h *reloadBranchHandler) Execute(io vm.LiveHandlerIO, s *vm.LiveControlState, env [4]vm.LiveValue) (bool, error) {
	if h.halt {
		return true, nil
	}
	return h.plan.Execute(io, s, env)
}

type reloadBranchDispatch struct {
	vm.LiveObject
	handlers []*reloadBranchHandler
	mapping  []int
	stop     bool
}

func (d *reloadBranchDispatch) Get(key vm.LiveValue) (vm.LiveValue, error) {
	if d.stop {
		return vm.LiveValue{Object: &reloadBranchHandler{halt: true}}, nil
	}
	i := int(key.Primitive.Num)
	if i < 0 || i >= len(d.mapping) {
		return vm.LiveValue{}, fmt.Errorf("unmapped opcode %d", i)
	}
	return vm.LiveValue{Object: d.handlers[d.mapping[i]]}, nil
}

// Executes the saved original program through its actual argument guard,
// JSON.parse and .reload conditional. Stops BEFORE either continuation: this
// does not simulate a server reply or prove which endpoint calls the method.
func TestLiveSavedReloadArgumentBranch(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	read := func(path string, target any) {
		raw, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			t.Skip("saved reference unavailable")
		}
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(raw, target); err != nil {
			t.Fatal(err)
		}
	}
	var extraction struct {
		Program  vm.Program
		Handlers []string
		SHA      string `json:"source_sha256"`
	}
	read("evidence/2026-10-21/sso-live-vm/reference-go/extraction.json", &extraction)
	if extraction.SHA != "24c29c31d8f2dff4d62252d0a8846be4693b59e2a1b3c8a04ef5c6dab2febf26" {
		t.Fatal("reference identity changed")
	}
	var startup struct {
		Mapping []int `json:"dispatch_mapping"`
	}
	read("evidence/2026-10-21/sso-reload/reference-startup/run904-go.json", &startup)
	raw, err := os.ReadFile("evidence/2026-10-21/sso-live-vm/reference-profile/ips-inline.js")
	if err != nil {
		t.Fatal(err)
	}
	layout, err := vm.DeriveLiveVMLayout(string(raw), extraction.Handlers)
	if err != nil {
		t.Fatal(err)
	}
	results := []map[string]any{}
	for _, test := range []struct {
		body        string
		want        int
		readsReload bool
	}{
		{"", 187457, false}, {"invalid", 106851, false}, {"{}", 106851, true}, {`{"reload":false}`, 106851, true}, {`{"reload":true}`, 187540, true},
	} {
		t.Run(test.body, func(t *testing.T) {
			r, err := vm.NewLiveCoreRealm()
			if err != nil {
				t.Fatal(err)
			}
			str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
			num := func(n int) vm.LiveValue { return vm.LivePrimitive(vm.Number(float64(n))) }
			d := &reloadBranchDispatch{mapping: startup.Mapping}
			for _, source := range extraction.Handlers {
				plan, ok := vm.CompileLiveHandlerWithLayout(source, layout)
				if !ok {
					t.Fatal("unmapped original handler")
				}
				d.handlers = append(d.handlers, &reloadBranchHandler{plan: plan, source: source})
			}
			io := r.HandlerIO()
			io.Calls = &vm.LiveCallRuntime{MetadataKey: str("test-metadata")}
			io.Closures = &vm.LiveClosureRuntime{ScopeValue: func(s *vm.LiveScope) vm.LiveValue { return vm.LiveValue{Object: &bootstrapScopeToken{s}} }}
			parentSlots, _ := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
			jsonGlobal, err := r.Global.Get(str("JSON"))
			if err != nil {
				t.Fatal(err)
			}
			if err = parentSlots.Set(str("409"), jsonGlobal); err != nil {
				t.Fatal(err)
			}
			slots, _ := vm.NewLiveArray(vm.LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
			scope := &vm.LiveScope{Slots: slots, Parent: &vm.LiveScope{Slots: parentSlots}, Caller: &vm.LiveControlFrame{PC: num(0)}}
			state := &vm.LiveControlState{Layout: layout, Frame: &vm.LiveControlFrame{PC: num(187435), Scope: scope, Args: []vm.LiveValue{str(test.body), vm.LivePrimitive(vm.Bool(false))}}}
			kernel, err := vm.NewLiveKernel(extraction.Program.Ints, vm.UTF16Units(*extraction.Program.StringTable), d, io, [4]vm.LiveValue{})
			if err != nil {
				t.Fatal(err)
			}
			kernel.Tags = vm.LiveOperandTags{String: 10, Double: 6, Null: 40, Undefined: 38, True: 28, False: 42}
			kernel.Limit = 100
			steps := []*vm.LiveKernelStep{}
			kernel.Observe = func(step *vm.LiveKernelStep) {
				pc := int(step.PC.Primitive.Num)
				if pc == 187457 || pc == 106851 || pc == 187540 {
					d.stop = true
				}
				steps = append(steps, step)
			}
			if err = kernel.Run(state); err != nil {
				t.Fatal(err)
			}
			final := int(steps[len(steps)-1].PC.Primitive.Num)
			readsReload := false
			for _, step := range steps {
				for _, read := range step.Reads {
					if read.Value.Object == nil && read.Value.Primitive.Kind == vm.KindString && read.Value.Primitive.Str == "reload" {
						readsReload = true
					}
				}
			}
			results = append(results, map[string]any{"input": test.body, "continuation_pc": final, "reload_property_read": readsReload, "steps": len(steps) - 1})
			if final != test.want || readsReload != test.readsReload {
				t.Fatalf("continuation=%d reload-read=%t", final, readsReload)
			}
		})
	}
	if !t.Failed() {
		if err := writeJSON("evidence/2026-10-22/tl-response-diagnosis/reload-branch.json", map[string]any{"source_sha256": extraction.SHA, "entry_pc": 187435, "scope_409": "controlled JSON builtin binding", "mapping": "saved startup dispatch snapshot", "stopped_before_continuation": true, "results": results}); err != nil {
			t.Fatal(err)
		}
	}
}
