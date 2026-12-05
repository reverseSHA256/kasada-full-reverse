package main

import (
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestLiveOpcodeRuntimeRetainsRemapsAndDuplicateSlots(t *testing.T) {
	get := "function(n,e,a,v,i,o){a(n,e(n)[e(n)])}"
	set := "function(n,e,a,v,i,o){e(n)[e(n)]=e(n)}"
	m := newLiveOpcodeRuntimeMap([]string{get, set, get})
	for _, observation := range []struct {
		opcode float64
		source string
	}{{130, get}, {130, get}, {130, set}, {7, get}, {7.5, get}} {
		m.observe(&vm.LiveKernelStep{Opcode: vm.LivePrimitive(vm.Number(observation.opcode)), Source: observation.source}, m.observations)
	}
	report := m.report()
	if report["observations"] != 5 || report["invalid_opcode_observations"] != 1 || report["runtime_opcode_count"] != 2 {
		t.Fatalf("incorrect observation accounting: %+v", report)
	}
	changed := report["opcodes_with_multiple_sources"].([]int)
	if len(changed) != 1 || changed[0] != 130 {
		t.Fatalf("lost dispatch remap: %+v", changed)
	}
	entries := report["entries"].([]liveOpcodeRuntimeEntry)
	if len(entries) != 3 || entries[1].Count != 2 || entries[1].FirstStep != 0 || entries[1].LastStep != 1 {
		t.Fatalf("lost source identity or interval: %+v", entries)
	}
	if slots := entries[1].Slots; len(slots) != 2 || slots[0] != 0 || slots[1] != 2 {
		t.Fatalf("duplicate source arbitrarily assigned to a slot: %v", slots)
	}
	for _, entry := range entries {
		if entry.SHA256 != entry.Plan.SHA256 || len(entry.Plan.Operations) == 0 {
			t.Fatalf("description not bound to dispatched source: %+v", entry)
		}
	}
}

func TestLiveOpcodeRuntimeWaitsForDispatchResolution(t *testing.T) {
	source := "function(n,e,a,v,i,o){a(n,e(n)[e(n)])}"
	other := "function(n,e,a,v,i,o){e(n)[e(n)]=e(n)}"
	m := newLiveOpcodeRuntimeMap([]string{source, other})
	outer, nested := &vm.LiveKernelStep{}, &vm.LiveKernelStep{}
	m.begin(outer, 0)
	outer.Opcode = vm.LivePrimitive(vm.Number(130))
	// A reentrant dispatcher lookup begins its own step before the outer
	// dispatch target has resolved. The outer identity must remain pending.
	m.begin(nested, 1)
	nested.Opcode, nested.Source = vm.LivePrimitive(vm.Number(130)), other
	third := &vm.LiveKernelStep{}
	m.begin(third, 2)
	if m.observations != 0 {
		t.Fatal("nested dispatch overtook unresolved outer lookup")
	}
	third.Opcode, third.Source = vm.LivePrimitive(vm.Number(130)), source
	outer.Source = source
	report := m.report()
	if report["observations"] != 3 || report["invalid_opcode_observations"] != 0 || len(report["entries"].([]liveOpcodeRuntimeEntry)) != 2 {
		t.Fatalf("observed incomplete step fields: %+v", report)
	}
	transitions := report["observed_dispatch_transitions"].([]liveOpcodeRuntimeTransition)
	if len(transitions) != 3 || transitions[0].Step != 0 || transitions[1].Step != 1 || transitions[2].Step != 2 {
		t.Fatalf("lost ordered dispatch transitions: %+v", transitions)
	}
	if m.report()["observations"] != 3 {
		t.Fatal("report counted the final pending step twice")
	}
}
