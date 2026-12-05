package vm

// definiteScopeSlots records slots initialized on every modeled path before
// each instruction. Scope lookup itself is dynamic: a declaration later in a
// function cannot shadow a parent slot before that declaration executes.
func definiteScopeSlots(f *Function, ins []Instruction, index map[int]int) map[int]map[int64]bool {
	universe := map[int64]bool{}
	for _, pc := range f.Instructions {
		in := ins[index[pc]]
		if scopeInitializer(in.Opcode) {
			if s, ok := intOperand(in, 0); ok {
				universe[int64(s)] = true
			}
		}
	}
	clone := func(src map[int64]bool) map[int64]bool {
		out := map[int64]bool{}
		for k := range src {
			out[k] = true
		}
		return out
	}
	pred := map[int][]int{}
	owned := map[int]bool{}
	for _, pc := range f.Instructions {
		owned[pc] = true
	}
	for _, pc := range f.Instructions {
		next, _ := successors(ins[index[pc]])
		for _, to := range next {
			if owned[to] {
				pred[to] = append(pred[to], pc)
			}
		}
	}
	// X/D can enter an installed handler from a later throwing/returning
	// instruction. Intersect all predecessors conservatively; do not hoist
	// declarations into catches/finally based only on the setup edge.
	for _, pc := range append(append([]int{}, f.Catch...), f.Finally...) {
		pred[pc] = append(pred[pc], f.Instructions...)
	}
	before, after := map[int]map[int64]bool{}, map[int]map[int64]bool{}
	for _, pc := range f.Instructions {
		before[pc] = clone(universe)
		after[pc] = clone(universe)
	}
	for changed := true; changed; {
		changed = false
		for _, pc := range f.Instructions {
			in := ins[index[pc]]
			state := map[int64]bool{}
			if pc != f.Entry && len(pred[pc]) > 0 {
				state = clone(after[pred[pc][0]])
				for _, p := range pred[pc][1:] {
					for slot := range state {
						if !after[p][slot] {
							delete(state, slot)
						}
					}
				}
			}
			out := clone(state)
			if scopeInitializer(in.Opcode) {
				if slot, ok := intOperand(in, 0); ok {
					out[int64(slot)] = true
				}
			}
			if !sameRegisters(before[pc], state) || !sameRegisters(after[pc], out) {
				changed = true
			}
			before[pc], after[pc] = state, out
		}
	}
	return before
}

func scopeInitializer(op int) bool { return op == 5 || op == 10 || op == 19 || op == 34 || op == 42 }

// Runtime-managed slots must share the explicit scope storage used by the
// try/exception helpers. Clearing one to undefined retains its presence (`in`).
func runtimeScopeSlots(f *Function, ins []Instruction, index map[int]int) map[int64]bool {
	managed := map[int64]bool{}
	for _, pc := range f.Instructions {
		in := ins[index[pc]]
		switch in.Opcode {
		case 14, 18, 34, 42:
			if slot, ok := intOperand(in, 0); ok {
				managed[int64(slot)] = true
			} else {
				// A computed slot can alias any named local in this function.
				for _, slot := range f.Declares {
					managed[slot] = true
				}
			}
		}
	}
	return managed
}

func sameRegisters(a, b map[int64]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// freelyReorderable excludes property/scope reads, coercions, constructors
// and calls: getters, Proxies and valueOf can execute user code. This models
// explicit JS effects, not implementation failures such as out-of-memory.
func freelyReorderable(in Instruction) bool {
	if in.Simplified != "" {
		return true
	}
	switch in.Opcode {
	case 20, 36, 49, 52, 71:
		return true
	}
	return false
}

func constantExpression(in Instruction) bool {
	if !freelyReorderable(in) {
		return false
	}
	for _, op := range in.Operands {
		if op.Kind == "register" {
			return false
		}
	}
	return true
}

func canInlineAt(in, consumer Instruction) bool {
	// The call lift reads fn before receiver (.apply); do not move a
	// receiver computation into that different evaluation position.
	switch consumer.Opcode {
	case 6, 29, 55, 59, 66, 69:
		// A property reference used directly as a call target would bind
		// its owner as `this`; original native-call handlers call a local.
		return false
	}
	if constantExpression(in) {
		return true
	}
	return len(consumer.Operands) > 0 && in.Dest != nil && regUse(consumer.Operands[0], *in.Dest)
}
