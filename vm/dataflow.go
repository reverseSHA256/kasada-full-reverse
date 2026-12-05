package vm

import (
	"fmt"
	"math"
	"sort"
)

// ReachingDefinitions describes instruction writes that may supply a register
// use. Entry denotes a value supplied with the frame. Unknown denotes an
// additional origin that this analysis cannot enumerate. External denotes a
// value supplied by, or possibly modified by, native/user code. DefinitionPCs
// identify writes, not constant values or resolved function identities.
type ReachingDefinitions struct {
	DefinitionPCs []int `json:"definition_pcs"`
	Entry         bool  `json:"entry,omitempty"`
	Unknown       bool  `json:"unknown,omitempty"`
	External      bool  `json:"external,omitempty"`
}

type RegisterUse struct {
	OperandIndex int    `json:"operand_index"`
	OperandPC    int    `json:"operand_pc"`
	Register     int64  `json:"register"`
	Role         string `json:"role,omitempty"`
	ReachingDefinitions
}

type RegisterDefinition struct {
	Register int64  `json:"register"`
	Kind     string `json:"kind"`
	ReachingDefinitions
}

// InstructionDataFlow retains provenance for each register operand, including
// repeated reads. Writes includes the implicit PC update and op55's implicit
// R2 result; op55 never acquires a fictitious destination operand.
type InstructionDataFlow struct {
	PC                  int                  `json:"pc"`
	Reachable           bool                 `json:"reachable"`
	ReachabilityUnknown bool                 `json:"reachability_unknown,omitempty"`
	ControlMayEscape    bool                 `json:"control_may_escape,omitempty"`
	Uses                []RegisterUse        `json:"uses"`
	Writes              []RegisterDefinition `json:"writes"`
	Effects             []string             `json:"effects,omitempty"`
}

type FunctionDataFlow struct {
	Entry int `json:"entry"`
	// Complete means the bounded fixed point converged over the supplied
	// function model. It does not mean application behavior is complete.
	Complete     bool                  `json:"complete"`
	Registers    []int64               `json:"registers"`
	Instructions []InstructionDataFlow `json:"instructions"`
	Edges        []Edge                `json:"edges"`
	Limitations  []string              `json:"limitations,omitempty"`
}

type DataFlowReport struct {
	// Complete is the conjunction of function-model convergence flags.
	Complete    bool               `json:"complete"`
	Functions   []FunctionDataFlow `json:"functions"`
	Limitations []string           `json:"limitations"`
}

// AnalyzeDataFlow computes an intraprocedural may-reaching-definitions fixed
// point over decoded instructions. It deliberately does not resolve calls.
// Native calls, getters, constructors and coercions are effect barriers: they
// may reenter the VM or modify aliased frame data. Handler edges merge states
// before and after a possible failure, with an explicit unknown origin.
//
// The analysis models logical VM register writes. Arbitrary replacement of
// register-array descriptors/prototypes, the dispatch array or decoder is not
// an established VM invariant and requires a runtime trace. Unknown effects
// must not be discarded when using this report for further analysis.
func AnalyzeDataFlow(ins []Instruction, fns []Function) DataFlowReport {
	return analyzeDataFlow(ins, fns, 32_000_000)
}

// The work bound is deterministic and shared across functions. It counts
// origin-set elements inspected by joins as well as register transfer work.
// Truncation invalidates precision explicitly instead of returning a partial
// fixed point as if it were complete.
func analyzeDataFlow(ins []Instruction, fns []Function, workLimit int) DataFlowReport {
	r := DataFlowReport{Complete: true, Functions: []FunctionDataFlow{}, Limitations: []string{
		"Intraprocedural may-reaching definitions; definition PCs do not establish values, reachability in the application, or call targets.",
		"Native/user effects may change aliased registers and scopes. Unknown/external origins are retained; arbitrary replacement of VM storage or dispatch requires runtime evidence.",
		"All instructions conservatively precede each recovered catch/finally entry, without proving that its handler is installed. Exceptional inputs merge pre-write and post-write states.",
		"Dynamic control transfers conservatively reach every instruction owned by the recovered function; transfers outside that function and interprocedural frame data are unresolved.",
		"External effects have an explicit control_may_escape flag. Ordinary-return edges do not model host code replacing the frame or its PC; those escapes remain unresolved.",
	}}
	budget := &flowBudget{remaining: workLimit, edgesRemaining: 1_000_000}
	index := make(map[int]Instruction, len(ins))
	for _, in := range ins {
		if _, exists := index[in.PC]; exists {
			r.Limitations = append(r.Limitations, fmt.Sprintf("Duplicate instruction PC %d; the first decoded instruction is retained.", in.PC))
			continue
		}
		index[in.PC] = in
	}
	if fns == nil {
		fns = RecoverFunctions(ins)
	}
	ordered := append([]Function{}, fns...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Entry < ordered[j].Entry })
	for _, fn := range ordered {
		flow := analyzeFunctionDataFlow(index, fn, budget)
		r.Complete = r.Complete && flow.Complete
		r.Functions = append(r.Functions, flow)
	}
	return r
}

// Immutable, sorted origin sets make equality and joins deterministic. The
// fixed point tracks every register at every instruction internally; the JSON
// retains operand-use provenance rather than repeating unused register sets.
type flowOrigin struct {
	pcs                      []int
	entry, unknown, external bool
}

type flowState []flowOrigin

type flowNode struct {
	in      Instruction
	normal  []int
	handler []int
	effects []string
	user    bool
	dynamic bool
}

type flowBudget struct{ remaining, edgesRemaining int }

func (b *flowBudget) spend(work int) bool {
	if work > b.remaining {
		b.remaining = 0
		return false
	}
	b.remaining -= work
	return true
}

func (b *flowBudget) spendEdges(edges int) bool {
	if edges > b.edgesRemaining {
		b.edgesRemaining = 0
		return false
	}
	b.edgesRemaining -= edges
	return true
}

func flowStateWork(state flowState) int {
	work := len(state)
	for _, origin := range state {
		work += len(origin.pcs)
	}
	return work
}

func analyzeFunctionDataFlow(index map[int]Instruction, fn Function, budget *flowBudget) FunctionDataFlow {
	out := FunctionDataFlow{Entry: fn.Entry, Complete: true, Registers: []int64{}, Instructions: []InstructionDataFlow{}, Edges: []Edge{}}
	pcs := append([]int{}, fn.Instructions...)
	pcs = uniq(pcs)
	nodes := make([]flowNode, 0, len(pcs))
	positions := make(map[int]int, len(pcs))
	registers := map[int64]bool{0: true, 1: true, 2: true, 3: true}
	for _, pc := range pcs {
		in, exists := index[pc]
		if !exists {
			out.Complete = false
			out.Limitations = append(out.Limitations, fmt.Sprintf("Instruction PC %d is absent from the decoded input.", pc))
			continue
		}
		positions[pc] = len(nodes)
		nodes = append(nodes, flowNode{in: in})
		if in.Dest != nil {
			registers[*in.Dest] = true
		}
		for _, op := range in.Operands {
			if reg, ok := flowRegister(op); ok {
				registers[reg] = true
			}
		}
	}
	for reg := range registers {
		out.Registers = append(out.Registers, reg)
	}
	sort.Slice(out.Registers, func(i, j int) bool { return out.Registers[i] < out.Registers[j] })
	regIndex := make(map[int64]int, len(out.Registers))
	for i, reg := range out.Registers {
		regIndex[reg] = i
	}
	handlers := map[int]string{}
	for _, pc := range fn.Catch {
		handlers[pc] = "catch"
	}
	for _, pc := range fn.Finally {
		if handlers[pc] != "" {
			handlers[pc] = "catch/finally"
		} else {
			handlers[pc] = "finally"
		}
	}
	// Include literal setup targets even when the caller supplied only a
	// partial Function descriptor instead of RecoverFunctions' metadata.
	for _, node := range nodes {
		if node.in.Opcode == 1 || node.in.Opcode == 4 {
			if pc, ok := flowTarget(node.in, 0); ok {
				kind := "catch"
				if node.in.Opcode == 1 {
					kind = "finally"
				}
				if prev := handlers[pc]; prev != "" && prev != kind {
					kind = "catch/finally"
				}
				handlers[pc] = kind
			}
		}
	}
	handlerPCs := make([]int, 0, len(handlers))
	for pc := range handlers {
		handlerPCs = append(handlerPCs, pc)
	}
	sort.Ints(handlerPCs)
	for _, pc := range handlerPCs {
		if _, ok := positions[pc]; !ok {
			out.Limitations = append(out.Limitations, fmt.Sprintf("%s target %d is outside this recovered function.", handlers[pc], pc))
		}
	}
	for k := range nodes {
		node := &nodes[k]
		node.effects, node.user = flowEffects(node.in)
		if node.user {
			node.effects = append(node.effects, "external_control_escape")
		}
		// Bound graph construction too: a malicious replacement program
		// could install a handler at every instruction, making the
		// conservative exceptional relation quadratic.
		if !budget.spend(1+len(handlerPCs)) || !budget.spendEdges(2+len(handlerPCs)) || len(out.Edges) > 250_000 {
			out.Complete = false
			break
		}
		targetIndex := -1
		switch node.in.Opcode {
		case 74:
			targetIndex = 0
		case 83, 86:
			targetIndex = 1
		}
		if targetIndex >= 0 {
			if pc, ok := flowTarget(node.in, targetIndex); ok {
				if to, exists := positions[pc]; exists {
					node.normal = append(node.normal, to)
					out.Edges = append(out.Edges, Edge{node.in.PC, pc, "branch"})
				} else {
					out.Limitations = append(out.Limitations, fmt.Sprintf("Control target %d at %d is outside this recovered function.", pc, node.in.PC))
				}
			} else {
				node.dynamic = true
			}
		}
		// op18 may resume a parked completion; explicit R0 stores also
		// invalidate a conventional fall-through-only CFG.
		if node.in.Opcode == 18 || (node.in.Dest != nil && *node.in.Dest == 0) || node.in.Opcode < 0 || node.in.Opcode > 86 {
			node.dynamic = true
		}
		if (node.in.Opcode == 1 || node.in.Opcode == 4) && len(node.in.Operands) > 0 && node.in.Operands[0].Kind != "null" {
			if _, ok := flowTarget(node.in, 0); !ok {
				node.dynamic = true // The installed handler can be anywhere.
			}
		}
		if node.dynamic {
			node.effects = append(node.effects, "dynamic_control")
			out.Limitations = append(out.Limitations, fmt.Sprintf("Control at %d can reach any owned instruction; its destination is unresolved.", node.in.PC))
		}
		if !terminal(node.in.Opcode) {
			if to, ok := positions[node.in.End]; ok {
				node.normal = append(node.normal, to)
				out.Edges = append(out.Edges, Edge{node.in.PC, node.in.End, "fallthrough"})
			}
		}
		for _, pc := range handlerPCs {
			if to, ok := positions[pc]; ok {
				node.handler = append(node.handler, to)
				out.Edges = append(out.Edges, Edge{node.in.PC, pc, handlers[pc]})
			}
		}
		node.normal = uniq(node.normal)
		node.effects = uniqueFlowStrings(node.effects)
	}
	sort.Slice(out.Edges, func(i, j int) bool {
		a, b := out.Edges[i], out.Edges[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		return a.Kind < b.Kind
	})
	before := make([]flowState, len(nodes))
	after := make([]flowState, len(nodes))
	queue := []int{}
	queued := make([]bool, len(nodes))
	enqueue := func(k int) {
		if !queued[k] {
			queued[k] = true
			queue = append(queue, k)
		}
	}
	if entry, ok := positions[fn.Entry]; ok {
		before[entry] = make(flowState, len(out.Registers))
		for i, reg := range out.Registers {
			before[entry][i] = flowOrigin{entry: true, external: reg != 0 && reg != 2}
		}
		enqueue(entry)
	} else {
		out.Complete = false
		out.Limitations = append(out.Limitations, fmt.Sprintf("Function entry %d is absent from its decoded instruction set.", fn.Entry))
	}
	for head := 0; head < len(queue); head++ {
		if !out.Complete || !budget.spend(len(out.Registers)) {
			out.Complete = false
			break
		}
		k := queue[head]
		queued[k] = false
		node := nodes[k]
		after[k] = transferFlow(node, before[k], regIndex)
		propagate := func(to int, state flowState) {
			if !out.Complete || !budget.spend(flowStateWork(state)+flowStateWork(before[to])) {
				out.Complete = false
				return
			}
			if joinFlowState(&before[to], state) {
				enqueue(to)
			}
		}
		for _, to := range node.normal {
			propagate(to, after[k])
		}
		if len(node.handler) > 0 || node.dynamic {
			if !budget.spend(flowStateWork(before[k]) + flowStateWork(after[k])) {
				out.Complete = false
				break
			}
			uncertain := cloneFlowState(before[k])
			joinFlowState(&uncertain, after[k])
			markFlowUnknown(uncertain, node.user)
			for _, to := range node.handler {
				propagate(to, uncertain)
			}
			if node.dynamic {
				for to := range nodes {
					propagate(to, uncertain)
				}
			}
		}
	}
	if !out.Complete {
		out.Limitations = append(out.Limitations, "Function model is incomplete or an analysis work/edge limit was reached; every reported origin is unknown and unvisited instructions have unknown reachability.")
	}
	for k, node := range nodes {
		in := node.in
		if !out.Complete && node.effects == nil {
			node.effects, node.user = flowEffects(in)
			if node.user {
				node.effects = append(node.effects, "external_control_escape")
			}
			node.effects = uniqueFlowStrings(node.effects)
		}
		entry := InstructionDataFlow{PC: in.PC, Reachable: before[k] != nil, ReachabilityUnknown: !out.Complete && before[k] == nil, ControlMayEscape: node.user, Uses: []RegisterUse{}, Writes: []RegisterDefinition{}, Effects: node.effects}
		for j, op := range in.Operands {
			reg, ok := flowRegister(op)
			if !ok {
				continue
			}
			origin := flowOrigin{unknown: true}
			if before[k] != nil {
				origin = before[k][regIndex[reg]]
				if reg == 0 {
					// Both tagged G and raw j increment the PC before
					// reading R0. It is not the incoming R0 value.
					origin = flowOrigin{pcs: []int{in.PC}, unknown: true}
				}
				if in.Opcode == 37 && j == 2 && len(in.Operands) > 1 && in.Operands[1].Kind == "register" {
					// QJS can convert the key before evaluating RHS;
					// Node/goja can convert it afterwards. Retain both.
					origin.unknown, origin.external = true, true
				}
			}
			origin.unknown = origin.unknown || !out.Complete
			entry.Uses = append(entry.Uses, RegisterUse{OperandIndex: j, OperandPC: op.PC, Register: reg, Role: flowUseRole(in.Opcode, j), ReachingDefinitions: publicFlowOrigin(origin)})
		}
		writeKinds := map[int64]string{0: "control"}
		if in.Dest != nil {
			writeKinds[*in.Dest] = "explicit"
			if *in.Dest == 0 {
				writeKinds[0] = "explicit_control"
			}
		}
		if in.Opcode == 55 {
			writeKinds[2] = "call_result"
		}
		for _, reg := range out.Registers {
			kind, ok := writeKinds[reg]
			if !ok {
				continue
			}
			origin := flowOrigin{unknown: true}
			if after[k] != nil {
				origin = after[k][regIndex[reg]]
			}
			origin.unknown = origin.unknown || !out.Complete
			entry.Writes = append(entry.Writes, RegisterDefinition{Register: reg, Kind: kind, ReachingDefinitions: publicFlowOrigin(origin)})
		}
		out.Instructions = append(out.Instructions, entry)
	}
	out.Limitations = uniqueFlowStrings(out.Limitations)
	return out
}

func transferFlow(node flowNode, before flowState, regs map[int64]int) flowState {
	out := cloneFlowState(before)
	if node.user {
		markFlowUnknown(out, true)
	}
	dependencies := flowOrigin{}
	for _, op := range node.in.Operands {
		if reg, ok := flowRegister(op); ok {
			origin := before[regs[reg]]
			dependencies.unknown = dependencies.unknown || origin.unknown || reg == 0
			dependencies.external = dependencies.external || origin.external
		}
	}
	value := flowOrigin{pcs: []int{node.in.PC}, unknown: dependencies.unknown || node.user, external: dependencies.external || node.user}
	out[regs[0]] = flowOrigin{pcs: []int{node.in.PC}, unknown: node.dynamic || node.user, external: node.user}
	if node.in.Dest != nil {
		out[regs[*node.in.Dest]] = value
	}
	if node.in.Opcode == 55 {
		out[regs[2]] = flowOrigin{pcs: []int{node.in.PC}, unknown: true, external: true}
	}
	return out
}

func flowEffects(in Instruction) ([]string, bool) {
	effects := []string{}
	user := false
	add := func(effect string) { effects = append(effects, effect); user = true }
	switch in.Opcode {
	case 0, 39:
		add("property_read")
	case 37:
		add("property_write")
	case 45:
		add("property_delete")
	case 6, 29, 66, 69:
		add("native_call")
	case 55:
		add("indirect_call")
		effects = append(effects, "frame_switch", "implicit_r2_write")
	case 11, 51, 62:
		add("constructor")
	case 59:
		add("closure_creation") // Mutable Object/Map/Array and metadata.
	case 5, 10, 14, 19, 28, 34, 42, 56:
		add("scope_access") // Slot keys, inherited setters, and aliased scopes.
	case 18:
		add("scope_access")
		effects = append(effects, "frame_unwind")
	case 65, 67:
		effects = append(effects, "frame_return")
	case 85:
		effects = append(effects, "frame_throw")
	case 1, 4:
		effects = append(effects, "handler_setup")
	case 8, 46, 68:
		add("object_operation")
	case 2, 3, 7, 9, 12, 13, 15, 17, 21, 22, 25, 26, 27, 31, 32, 33, 35, 38, 40, 41, 43, 44, 47, 50, 53, 54, 57, 58, 60, 61, 63, 64, 75, 76, 77, 78, 79:
		for _, op := range in.Operands {
			if op.Kind == "register" {
				add("coercion")
				break
			}
		}
	}
	if in.Dest != nil && (*in.Dest == 0 || *in.Dest == 1) {
		effects = append(effects, "frame_storage_write")
		if *in.Dest == 1 {
			add("frame_alias")
		}
	}
	if in.Opcode < 0 || in.Opcode > 86 {
		add("unknown_opcode")
	}
	return effects, user
}

func flowUseRole(opcode, operand int) string {
	switch opcode {
	case 6, 29, 66, 69:
		if operand == 0 {
			return "call_target"
		}
	case 55:
		switch operand {
		case 0:
			return "call_receiver"
		case 1:
			return "call_target"
		case 2:
			return "call_arguments"
		}
	case 51:
		if operand == 0 {
			return "constructor_target"
		}
	case 74:
		return "control_target"
	case 83, 86:
		if operand == 1 {
			return "control_target"
		}
	}
	return ""
}

func flowRegister(op Operand) (int64, bool) {
	if op.Kind != "register" {
		return 0, false
	}
	switch value := op.Value.(type) {
	case int64:
		return value, true
	case int:
		return int64(value), true
	case int32:
		return int64(value), true
	}
	return 0, false
}

func flowTarget(in Instruction, operand int) (int, bool) {
	if operand >= len(in.Operands) {
		return 0, false
	}
	op := in.Operands[operand]
	if op.Kind == "integer" {
		if value, ok := op.Value.(int64); ok && int64(int(value)) == value {
			return int(value), true
		}
	}
	if op.Kind == "number" {
		if value, ok := op.Value.(float64); ok && !math.IsNaN(value) && !math.IsInf(value, 0) && value >= math.MinInt && value < math.MaxInt && float64(int(value)) == value {
			return int(value), true
		}
	}
	return 0, false
}

func cloneFlowState(state flowState) flowState {
	return append(flowState(nil), state...)
}

func markFlowUnknown(state flowState, external bool) {
	for k := range state {
		state[k].unknown = true
		state[k].external = state[k].external || external
	}
}

func joinFlowState(dst *flowState, src flowState) bool {
	if src == nil {
		return false
	}
	if *dst == nil {
		*dst = cloneFlowState(src)
		return true
	}
	changed := false
	for k, origin := range src {
		a := &(*dst)[k]
		pcs := unionFlowPCs(a.pcs, origin.pcs)
		if len(pcs) != len(a.pcs) || (!a.entry && origin.entry) || (!a.unknown && origin.unknown) || (!a.external && origin.external) {
			a.pcs = pcs
			a.entry = a.entry || origin.entry
			a.unknown = a.unknown || origin.unknown
			a.external = a.external || origin.external
			changed = true
		}
	}
	return changed
}

func unionFlowPCs(a, b []int) []int {
	if len(b) == 0 {
		return a
	}
	out := make([]int, 0, len(a)+len(b))
	for i, j := 0, 0; i < len(a) || j < len(b); {
		var value int
		if j == len(b) || (i < len(a) && a[i] < b[j]) {
			value = a[i]
			i++
		} else if i == len(a) || b[j] < a[i] {
			value = b[j]
			j++
		} else {
			value = a[i]
			i++
			j++
		}
		out = append(out, value)
	}
	return out
}

func publicFlowOrigin(origin flowOrigin) ReachingDefinitions {
	return ReachingDefinitions{DefinitionPCs: append([]int{}, origin.pcs...), Entry: origin.entry, Unknown: origin.unknown, External: origin.external}
}

func uniqueFlowStrings(values []string) []string {
	sort.Strings(values)
	out := values[:0]
	for _, value := range values {
		if len(out) == 0 || out[len(out)-1] != value {
			out = append(out, value)
		}
	}
	return out
}
