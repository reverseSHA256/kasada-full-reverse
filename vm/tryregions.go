package vm

// FinallyRegion is the code between op1 (set_finally_addr L) and L.
type FinallyRegion struct {
	Setup   int   `json:"setup"`
	Finally int   `json:"finally"`
	Jumps   int   `json:"jumps"`
	Escapes []int `json:"escapes,omitempty"` // jump targets outside [Setup, Finally]
	Returns []int `json:"returns,omitempty"` // op65/op67 PCs: return through finally
}

// slotOps are the handlers whose first operand is a scope slot number.
var slotOps = map[int]bool{5: true, 10: true, 14: true, 18: true, 19: true, 28: true, 34: true, 42: true, 56: true}

func intOperand(in Instruction, j int) (int, bool) {
	if j >= len(in.Operands) || in.Operands[j].Kind != "integer" {
		return 0, false
	}
	return int(in.Operands[j].Value.(int64)), true
}

// jumpTarget returns the literal target of op74/op83/op86.
func jumpTarget(in Instruction) (int, bool) {
	switch in.Opcode {
	case 74:
		return intOperand(in, 0)
	case 83, 86:
		return intOperand(in, 1)
	}
	return 0, false
}

// FinallyRegions lists finally-protected ranges and the control transfers
// inside them. A jump escaping a range would be a break/continue that must
// run the finally through op18's scope.P/e counter.
func FinallyRegions(ins []Instruction) []FinallyRegion {
	var out []FinallyRegion
	for _, in := range ins {
		if in.Opcode != 1 {
			continue
		}
		end, ok := intOperand(in, 0)
		if !ok {
			continue // set_finally_addr null clears the handler
		}
		r := FinallyRegion{Setup: in.PC, Finally: end}
		for _, x := range ins {
			if x.PC <= in.PC || x.PC >= end {
				continue
			}
			if t, ok := jumpTarget(x); ok {
				r.Jumps++
				if t < in.PC || t > end {
					r.Escapes = append(r.Escapes, t)
				}
			}
			if x.Opcode == 65 || x.Opcode == 67 {
				r.Returns = append(r.Returns, x.PC)
			}
		}
		out = append(out, r)
	}
	return out
}

// SlotUsers records which instructions touch one try-state slot.
type SlotUsers struct {
	Save    []int `json:"save"`
	Restore []int `json:"restore"`
	Other   []int `json:"other,omitempty"`
}

// TryStateSlots maps each slot saved by op34 to every instruction that names
// the same slot number.
func TryStateSlots(ins []Instruction) map[int]*SlotUsers {
	out := map[int]*SlotUsers{}
	for _, in := range ins {
		if s, ok := intOperand(in, 0); ok && in.Opcode == 34 {
			out[s] = &SlotUsers{}
		}
	}
	for _, in := range ins {
		s, ok := intOperand(in, 0)
		if !ok || !slotOps[in.Opcode] || out[s] == nil {
			continue
		}
		switch in.Opcode {
		case 34:
			out[s].Save = append(out[s].Save, in.PC)
		case 14:
			out[s].Restore = append(out[s].Restore, in.PC)
		default:
			out[s].Other = append(out[s].Other, in.PC)
		}
	}
	return out
}
