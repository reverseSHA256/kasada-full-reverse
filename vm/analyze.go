package vm

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
)

type Request struct {
	Program *Program `json:"program,omitempty"`
	Start   int      `json:"start,omitempty"`
	End     int      `json:"end,omitempty"`
	Query   string   `json:"query,omitempty"`
}
type Edge struct {
	From int    `json:"from"`
	To   int    `json:"to"`
	Kind string `json:"kind"`
}
type Reference struct {
	PC        int    `json:"pc"`
	OperandPC int    `json:"operand_pc"`
	Kind      string `json:"kind"`
	Value     string `json:"value"`
}
type Report struct {
	Pipeline       []string          `json:"pipeline"`
	SHA256         string            `json:"sha256"`
	ArtifactHashes map[string]string `json:"artifact_hashes"`
	WordCount      int               `json:"word_count"`
	CodeEnd        int               `json:"code_end"`
	TrailingData   []int64           `json:"trailing_data"`
	Instructions   []Instruction     `json:"instructions"`
	Edges          []Edge            `json:"edges"`
	References     []Reference       `json:"references"`
	Entries        []int             `json:"closure_entries"`
	Functions      []Function        `json:"functions"`
	DataFlow       DataFlowReport    `json:"data_flow"`
	Limitations    []string          `json:"limitations"`
}

type Pipeline struct{ image *Image }

func NewPipeline(image *Image) *Pipeline { return &Pipeline{image: image} }

// Analyze is the single entry point used by both CLI and HTTP. There is no
// alternate request route that emits results without validation and decoding.
func (p *Pipeline) Analyze(ctx context.Context, req Request) (*Report, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	image := p.image
	if req.Program != nil {
		data, err := json.Marshal(req.Program)
		if err != nil {
			return nil, err
		}
		checked, err := ParseProgram(data)
		if err != nil {
			return nil, err
		}
		image = image.WithProgram(checked)
	}
	end := req.End
	if end == 0 {
		end = image.CodeEnd
	}
	ins, err := image.Disassemble(req.Start, end)
	if err != nil {
		return nil, err
	}
	data, _ := json.Marshal(struct {
		Ints  []int64 `json:"ints"`
		Table string  `json:"string_table"`
	}{image.Program.Ints, image.Table})
	r := &Report{Pipeline: []string{"validate", "disassemble", "lift", "control_flow", "references"}, SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), ArtifactHashes: image.Hashes, WordCount: len(image.Program.Ints), Instructions: ins, Edges: []Edge{}, References: []Reference{}, Entries: []int{}, Limitations: []string{
		"Static decoding and effect lifting; no claim that instructions were executed or branches are reachable.",
		"Calls, frame returns, dynamic branch targets and exception/finally unwinding need runtime evidence; CFG edges are an approximation.",
		"No constant propagation across mutable registers, scope chains or function calls is assumed.",
		"Handler names are analyst labels for the validated 87-handler snapshot, not a version-independent ISA.",
	}}
	boundaries := map[int]bool{}
	for _, in := range ins {
		boundaries[in.PC] = true
	}
	r.Pipeline = []string{"validate", "disassemble", "lift", "deobfuscate", "control_flow", "references"}
	r.CodeEnd = image.CodeEnd
	r.TrailingData = append([]int64{}, image.Program.Ints[image.CodeEnd:]...)
	if len(r.TrailingData) > 0 {
		r.Limitations = append(r.Limitations, "Final word is bootstrap string-table offset data from p.js, excluded from code and preserved in trailing_data.")
	}
	entrySet := map[int]bool{}
	for _, in := range ins {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for _, op := range in.Operands {
			if op.Kind == "string" && (req.Query == "" || op.Value == req.Query) {
				r.References = append(r.References, Reference{in.PC, op.PC, "string", op.Value.(string)})
			}
		}
		target := func(index int, kind string) {
			op := in.Operands[index]
			var dest int
			switch value := op.Value.(type) {
			case int64:
				if op.Kind != "integer" {
					r.Limitations = append(r.Limitations, fmt.Sprintf("%s target at %d is dynamic (%s)", kind, in.PC, op.Text))
					return
				}
				dest = int(value)
			case float64:
				if op.Kind != "number" || value != float64(int(value)) {
					return
				}
				dest = int(value)
			default:
				r.Limitations = append(r.Limitations, fmt.Sprintf("%s target at %d unresolved (%s)", kind, in.PC, op.Text))
				return
			}
			r.Edges = append(r.Edges, Edge{in.PC, dest, kind})
			if kind == "closure" {
				entrySet[dest] = true
			}
			if dest < req.Start || dest >= end {
				r.Limitations = append(r.Limitations, fmt.Sprintf("%s target %d from %d is outside analyzed range", kind, dest, in.PC))
			} else if !boundaries[dest] {
				r.Limitations = append(r.Limitations, fmt.Sprintf("%s target %d from %d is not an instruction boundary", kind, dest, in.PC))
			}
		}
		switch in.Opcode {
		case 74:
			target(0, "jump")
		case 83, 86:
			target(1, "branch")
		case 59:
			target(0, "closure")
		case 1:
			if in.Operands[0].Text != "null" {
				target(0, "finally")
			}
		case 4:
			if in.Operands[0].Text != "null" {
				target(0, "catch")
			}
		}
		terminal := in.Opcode == 65 || in.Opcode == 67 || in.Opcode == 72 || in.Opcode == 74 || in.Opcode == 85
		if !terminal && in.End < end {
			r.Edges = append(r.Edges, Edge{in.PC, in.End, "fallthrough"})
		}
	}
	for entry := range entrySet {
		r.Entries = append(r.Entries, entry)
	}
	sort.Ints(r.Entries)
	r.Functions = RecoverFunctions(ins)
	r.Pipeline = append(r.Pipeline, "functions")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.DataFlow = AnalyzeDataFlow(ins, r.Functions)
	r.Pipeline = append(r.Pipeline, "data_flow")
	return r, nil
}
