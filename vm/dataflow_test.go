package vm

import (
	"encoding/json"
	"reflect"
	"testing"
)

func flowReg(reg int64) Operand {
	return Operand{Kind: "register", Value: reg}
}

func flowInt(value int64) Operand {
	return Operand{Kind: "integer", Value: value}
}

func flowInstruction(pc, opcode int, dest *int64, operands ...Operand) Instruction {
	for k := range operands {
		operands[k].PC = 1000 + pc*10 + k
	}
	return Instruction{PC: pc, End: pc + 1, Opcode: opcode, Dest: dest, Operands: operands}
}

func flowDest(reg int64) *int64 { return &reg }

func flowTestFunction(t *testing.T, ins []Instruction) FunctionDataFlow {
	t.Helper()
	pcs := make([]int, len(ins))
	for k, in := range ins {
		pcs[k] = in.PC
	}
	r := AnalyzeDataFlow(ins, []Function{{Entry: ins[0].PC, Instructions: pcs}})
	if len(r.Functions) != 1 {
		t.Fatalf("functions = %d", len(r.Functions))
	}
	return r.Functions[0]
}

func flowAt(t *testing.T, fn FunctionDataFlow, pc int) InstructionDataFlow {
	t.Helper()
	for _, in := range fn.Instructions {
		if in.PC == pc {
			return in
		}
	}
	t.Fatalf("missing PC %d", pc)
	return InstructionDataFlow{}
}

func flowUseAt(t *testing.T, fn FunctionDataFlow, pc, operand int) RegisterUse {
	t.Helper()
	for _, use := range flowAt(t, fn, pc).Uses {
		if use.OperandIndex == operand {
			return use
		}
	}
	t.Fatalf("missing PC %d operand %d", pc, operand)
	return RegisterUse{}
}

func TestDataFlowStrongWritesAndEntryOrigins(t *testing.T) {
	fn := flowTestFunction(t, []Instruction{
		flowInstruction(0, 52, flowDest(4), flowInt(7)),
		flowInstruction(1, 52, flowDest(5), flowReg(4)),
		flowInstruction(2, 52, flowDest(4), flowInt(9)),
		flowInstruction(3, 52, flowDest(6), flowReg(4)),
		flowInstruction(4, 52, flowDest(7), flowReg(8)),
		flowInstruction(5, 72, nil),
	})
	for _, test := range []struct{ pc, definition int }{{1, 0}, {3, 2}} {
		use := flowUseAt(t, fn, test.pc, 0)
		if !reflect.DeepEqual(use.DefinitionPCs, []int{test.definition}) || use.Entry || use.Unknown || use.External {
			t.Errorf("PC %d origin = %+v", test.pc, use)
		}
	}
	entry := flowUseAt(t, fn, 4, 0)
	if !entry.Entry || !entry.External || entry.Unknown || len(entry.DefinitionPCs) != 0 {
		t.Fatalf("incoming argument origin = %+v", entry)
	}
}

func TestDataFlowJoinsBothBranchDefinitions(t *testing.T) {
	fn := flowTestFunction(t, []Instruction{
		flowInstruction(0, 83, nil, flowReg(8), flowInt(3)),
		flowInstruction(1, 52, flowDest(4), flowInt(1)),
		flowInstruction(2, 74, nil, flowInt(4)),
		flowInstruction(3, 52, flowDest(4), flowInt(2)),
		flowInstruction(4, 52, flowDest(5), flowReg(4)),
		flowInstruction(5, 72, nil),
	})
	use := flowUseAt(t, fn, 4, 0)
	if !reflect.DeepEqual(use.DefinitionPCs, []int{1, 3}) || use.Entry || use.Unknown || use.External {
		t.Fatalf("join origin = %+v", use)
	}
	// The second path now reaches the join without writing R4. A syntactic
	// declaration on one path cannot erase the incoming frame value.
	partial := flowTestFunction(t, []Instruction{
		flowInstruction(0, 83, nil, flowReg(8), flowInt(3)),
		flowInstruction(1, 52, flowDest(4), flowInt(1)),
		flowInstruction(2, 74, nil, flowInt(3)),
		flowInstruction(3, 52, flowDest(5), flowReg(4)),
		flowInstruction(4, 72, nil),
	})
	use = flowUseAt(t, partial, 3, 0)
	if !reflect.DeepEqual(use.DefinitionPCs, []int{1}) || !use.Entry || !use.External {
		t.Fatalf("partial join origin = %+v", use)
	}
}

func TestDataFlowLoopReachesFixedPoint(t *testing.T) {
	fn := flowTestFunction(t, []Instruction{
		flowInstruction(0, 52, flowDest(4), flowInt(1)),
		flowInstruction(1, 52, flowDest(5), flowReg(4)),
		flowInstruction(2, 83, nil, flowReg(8), flowInt(4)),
		flowInstruction(3, 52, flowDest(4), flowInt(2)),
		flowInstruction(4, 86, nil, flowReg(9), flowInt(1)),
		flowInstruction(5, 52, flowDest(6), flowReg(4)),
		flowInstruction(6, 72, nil),
	})
	for _, pc := range []int{1, 5} {
		use := flowUseAt(t, fn, pc, 0)
		if !reflect.DeepEqual(use.DefinitionPCs, []int{0, 3}) || use.Entry || use.Unknown {
			t.Errorf("loop PC %d = %+v", pc, use)
		}
	}
}

func TestDataFlowEffectsRetainExternalClobber(t *testing.T) {
	for _, opcode := range []int{0, 11, 39, 43, 51, 55, 59, 62, 69} {
		t.Run(names[opcode], func(t *testing.T) {
			operands := []Operand{flowReg(7), flowInt(1)}
			if opcode == 55 {
				operands = []Operand{{Kind: "undefined"}, flowReg(7), flowReg(8)}
			}
			dest := flowDest(6)
			if opcode == 55 {
				dest = nil
			}
			fn := flowTestFunction(t, []Instruction{
				flowInstruction(0, 52, flowDest(4), flowInt(1)),
				flowInstruction(1, opcode, dest, operands...),
				flowInstruction(2, 52, flowDest(5), flowReg(4)),
				flowInstruction(3, 72, nil),
			})
			use := flowUseAt(t, fn, 2, 0)
			if !reflect.DeepEqual(use.DefinitionPCs, []int{0}) || !use.Unknown || !use.External {
				t.Fatalf("effect was incorrectly transparent: %+v", use)
			}
			if !flowAt(t, fn, 1).ControlMayEscape {
				t.Fatal("external frame/PC escape is not recorded")
			}
		})
	}
}

func TestDataFlowOp55ImplicitResultAndCallRoles(t *testing.T) {
	fn := flowTestFunction(t, []Instruction{
		flowInstruction(0, 52, flowDest(2), flowInt(99)),
		flowInstruction(1, 55, nil, Operand{Kind: "undefined"}, flowReg(6), flowReg(7)),
		flowInstruction(2, 52, flowDest(8), flowReg(2)),
		flowInstruction(3, 72, nil),
	})
	use := flowUseAt(t, fn, 2, 0)
	if !reflect.DeepEqual(use.DefinitionPCs, []int{1}) || use.Entry || !use.Unknown || !use.External {
		t.Fatalf("R2 result = %+v", use)
	}
	call := flowAt(t, fn, 1)
	if len(call.Writes) != 2 || call.Writes[0].Register != 0 || call.Writes[1].Register != 2 || call.Writes[1].Kind != "call_result" {
		t.Fatalf("implicit writes = %+v", call.Writes)
	}
	if len(call.Uses) != 2 || call.Uses[0].Role != "call_target" || call.Uses[1].Role != "call_arguments" {
		t.Fatalf("call operand roles = %+v", call.Uses)
	}
	if !call.Uses[0].Entry || !call.Uses[0].External {
		t.Fatalf("external call target was treated as resolved: %+v", call.Uses[0])
	}
}

func TestDataFlowHandlersIncludeFailedAndCompletedWrites(t *testing.T) {
	for _, setup := range []int{1, 4} {
		t.Run(names[setup], func(t *testing.T) {
			fn := flowTestFunction(t, []Instruction{
				flowInstruction(0, setup, nil, flowInt(4)),
				flowInstruction(1, 52, flowDest(4), flowInt(1)),
				flowInstruction(2, 0, flowDest(4), flowReg(7), Operand{Kind: "string", Value: "x"}),
				flowInstruction(3, 72, nil),
				flowInstruction(4, 52, flowDest(8), flowReg(4)),
				flowInstruction(5, 72, nil),
			})
			use := flowUseAt(t, fn, 4, 0)
			if !reflect.DeepEqual(use.DefinitionPCs, []int{1, 2}) || !use.Entry || !use.Unknown || !use.External {
				t.Fatalf("handler input loses a possible origin: %+v", use)
			}
		})
	}
}

func TestDataFlowDynamicControlNeverUsesOnlyFallthrough(t *testing.T) {
	fn := flowTestFunction(t, []Instruction{
		flowInstruction(0, 52, flowDest(4), flowInt(1)),
		flowInstruction(1, 74, nil, flowReg(8)),
		flowInstruction(2, 52, flowDest(4), flowInt(2)),
		flowInstruction(3, 52, flowDest(5), flowReg(4)),
		flowInstruction(4, 72, nil),
	})
	use := flowUseAt(t, fn, 3, 0)
	if !reflect.DeepEqual(use.DefinitionPCs, []int{0, 2}) || !use.Unknown || !flowAt(t, fn, 2).Reachable {
		t.Fatalf("dynamic jump lost possible paths: %+v", use)
	}
	if len(fn.Limitations) == 0 {
		t.Fatal("dynamic control has no recorded limitation")
	}
}

func TestDataFlowR0ReadIsInstructionLocal(t *testing.T) {
	fn := flowTestFunction(t, []Instruction{
		flowInstruction(0, 52, flowDest(4), flowInt(1)),
		flowInstruction(1, 52, flowDest(5), flowReg(0)),
		flowInstruction(2, 72, nil),
	})
	use := flowUseAt(t, fn, 1, 0)
	if !reflect.DeepEqual(use.DefinitionPCs, []int{1}) || !use.Unknown {
		t.Fatalf("R0 incorrectly used the preceding instruction's PC: %+v", use)
	}
}

func TestDataFlowObjectKeyOrderRetainsRuntimeUncertainty(t *testing.T) {
	fn := flowTestFunction(t, []Instruction{
		flowInstruction(0, 52, flowDest(7), flowInt(5)),
		flowInstruction(1, 37, nil, flowReg(5), flowReg(6), flowReg(7)),
		flowInstruction(2, 72, nil),
	})
	use := flowUseAt(t, fn, 1, 2)
	if !reflect.DeepEqual(use.DefinitionPCs, []int{0}) || !use.Unknown || !use.External {
		t.Fatalf("assumed a universal property-key conversion order: %+v", use)
	}
}

func TestDataFlowEmptyAndPartialFunctionSets(t *testing.T) {
	r := AnalyzeDataFlow(nil, []Function{{Entry: 1}, {Entry: 3, Instructions: []int{3}}})
	if len(r.Functions) != 2 || len(r.Functions[0].Instructions) != 0 || len(r.Functions[1].Limitations) == 0 {
		t.Fatalf("partial functions = %+v", r)
	}
	ins := []Instruction{flowInstruction(0, 72, nil)}
	r = AnalyzeDataFlow(ins, []Function{{Entry: 1, Instructions: []int{0}}})
	if flowAt(t, r.Functions[0], 0).Reachable {
		t.Fatal("absent entry fabricated reachability")
	}
}

func TestDataFlowWorkBoundCannotReturnFalsePrecision(t *testing.T) {
	ins := []Instruction{
		flowInstruction(0, 52, flowDest(4), flowInt(1)),
		flowInstruction(1, 52, flowDest(5), flowReg(4)),
		flowInstruction(2, 74, nil, flowReg(8)),
		flowInstruction(3, 52, flowDest(6), flowReg(4)),
		flowInstruction(4, 72, nil),
	}
	fn := Function{Entry: 0, Instructions: []int{0, 1, 2, 3, 4}}
	r := analyzeDataFlow(ins, []Function{fn}, 10)
	if r.Complete || r.Functions[0].Complete {
		t.Fatal("work-limited result incorrectly claims a fixed point")
	}
	for _, in := range r.Functions[0].Instructions {
		if !in.Reachable && !in.ReachabilityUnknown {
			t.Errorf("truncation fabricated unreachability at %d", in.PC)
		}
		for _, use := range in.Uses {
			if !use.Unknown {
				t.Errorf("truncated operand claims precise provenance: %+v", use)
			}
		}
		for _, write := range in.Writes {
			if !write.Unknown {
				t.Errorf("truncated write claims precise provenance: %+v", write)
			}
		}
	}
}

func TestDataFlowCorpusDeterministicAndComplete(t *testing.T) {
	image := fixture(t)
	ins, err := image.Disassemble(0, image.CodeEnd)
	if err != nil {
		t.Fatal(err)
	}
	fns := RecoverFunctions(ins)
	r := AnalyzeDataFlow(ins, fns)
	if !r.Complete {
		t.Fatal("corpus did not reach a fixed point within the work bound")
	}
	if len(r.Functions) != len(fns) {
		t.Fatalf("functions = %d, want %d", len(r.Functions), len(fns))
	}
	for k, fn := range r.Functions {
		if len(fn.Instructions) != len(fns[k].Instructions) {
			t.Errorf("f%d lost instructions: %d, want %d", fn.Entry, len(fn.Instructions), len(fns[k].Instructions))
		}
		for _, in := range fn.Instructions {
			if !in.Reachable {
				t.Errorf("recovered f%d PC %d lacks a reaching state", fn.Entry, in.PC)
			}
		}
	}
	first, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	// Permute input order: output follows PCs, entries and register numbers,
	// never map iteration order or the caller's instruction ordering.
	for left, right := 0, len(ins)-1; left < right; left, right = left+1, right-1 {
		ins[left], ins[right] = ins[right], ins[left]
	}
	for k := range fns {
		fns[k].Instructions = append([]int{}, fns[k].Instructions...)
		for left, right := 0, len(fns[k].Instructions)-1; left < right; left, right = left+1, right-1 {
			fns[k].Instructions[left], fns[k].Instructions[right] = fns[k].Instructions[right], fns[k].Instructions[left]
		}
	}
	second, err := json.Marshal(AnalyzeDataFlow(ins, fns))
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("analysis depends on input order")
	}
}
