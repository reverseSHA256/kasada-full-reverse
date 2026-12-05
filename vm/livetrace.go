package vm

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

type LiveTraceRead struct {
	Kind     string `json:"kind"`
	PC, End  int
	Observed *LiveObservedValue `json:"observed,omitempty"`
	Threw    bool               `json:"threw,omitempty"`
}

// Opaque identities are meaningful only within one original runtime capture.
// String IDs refer to that capture's separately retained UTF-16 pool.
type LiveObservedValue struct {
	Type    string          `json:"type"`
	ID      int             `json:"id,omitempty"`
	Value   json.RawMessage `json:"value,omitempty"`
	Special string          `json:"special,omitempty"`
}
type LiveTraceStep struct {
	PC, Opcode    int
	Sequence      int `json:"sequence"`
	Handler       string
	HandlerID     int `json:"handler_id"`
	Reads         []LiveTraceRead
	NextPC        int                `json:"next_pc"`
	FrameID       int                `json:"frame_id,omitempty"`
	ScopeID       int                `json:"scope_id,omitempty"`
	FrameSwitched bool               `json:"frame_switched,omitempty"`
	CallResult    *LiveObservedValue `json:"call_result,omitempty"`
	HandlerThrew  bool               `json:"handler_threw,omitempty"`
}
type LiveTraceVerification struct {
	Steps              int               `json:"steps"`
	Reads              int               `json:"reads"`
	DispatchRemaps     int               `json:"dispatch_remaps"`
	NoncontiguousReads int               `json:"noncontiguous_reads"`
	PartialHandlers    int               `json:"partial_handlers"`
	Instructions       []LiveInstruction `json:"instructions"`
	Issues             []string          `json:"issues"`
}

// VerifyLiveTrace uses observed dispatch identities and observed operand PCs,
// while independently decoding every operand in Go. It explicitly accounts for
// mid-handler jumps and dispatch permutation instead of flattening them away.
// This verifies a trace; it does not generate or pretend to execute that trace.
func VerifyLiveTrace(ex *LiveExtraction, profile LiveReadProfile, trace []LiveTraceStep) (LiveTraceVerification, error) {
	r := LiveTraceVerification{Steps: len(trace), Issues: []string{}, Instructions: []LiveInstruction{}}
	if err := validateLiveProfile(ex, profile); err != nil {
		return r, err
	}
	indices := map[string]int{}
	for i, h := range profile.Handlers {
		indices[h.SHA256] = i
	}
	table := UTF16Units(*ex.Program.StringTable)
	for _, step := range trace {
		if step.PC < 0 || step.PC >= len(ex.Program.Ints)-1 {
			r.Issues = append(r.Issues, fmt.Sprintf("PC %d outside program", step.PC))
			continue
		}
		if ex.Program.Ints[step.PC] != int64(step.Opcode) {
			r.Issues = append(r.Issues, fmt.Sprintf("PC %d opcode changed from original words", step.PC))
		}
		hash := fmt.Sprintf("%x", sha256.Sum256([]byte(step.Handler)))
		index, ok := indices[hash]
		if !ok {
			r.Issues = append(r.Issues, fmt.Sprintf("PC %d handler identity absent from decoded pool", step.PC))
			continue
		}
		if index != step.Opcode {
			r.DispatchRemaps++
		}
		plan := profile.Handlers[index].Reads
		if len(step.Reads) < len(plan) {
			r.PartialHandlers++
		} else if len(step.Reads) > len(plan) {
			r.Issues = append(r.Issues, fmt.Sprintf("PC %d has extra operand reads", step.PC))
		}
		in := LiveInstruction{PC: step.PC, Opcode: index, Reads: []LiveRead{}}
		previous := step.PC + 1
		for i, read := range step.Reads {
			r.Reads++
			if read.PC != previous {
				r.NoncontiguousReads++
			}
			if i >= len(plan) || read.Kind != plan[i] {
				r.Issues = append(r.Issues, fmt.Sprintf("PC %d read %d kind differs from original handler probes", step.PC, i))
			}
			o, end, err := liveReadOperand(ex.Program.Ints, table, read.PC, read.Kind)
			if err != nil {
				r.Issues = append(r.Issues, fmt.Sprintf("PC %d read %d: %v", step.PC, i, err))
				continue
			}
			if end != read.End {
				r.Issues = append(r.Issues, fmt.Sprintf("PC %d operand %d ends at %d, original ends at %d", step.PC, i, end, read.End))
			}
			in.Reads = append(in.Reads, LiveRead{Kind: read.Kind, Operand: o})
			in.End = end
			previous = read.End
		}
		r.Instructions = append(r.Instructions, in)
	}
	if len(r.Issues) > 0 {
		return r, fmt.Errorf("live trace verification found %d issues", len(r.Issues))
	}
	return r, nil
}
