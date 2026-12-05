package vm

import (
	"crypto/sha256"
	"fmt"
	"math"
	"strconv"
)

// LiveReadProfile is generated from controlled runs of the original handlers.
// Successful paths must agree on operand order. It carries source identities;
// a profile for one generated pool cannot silently decode another pool.
type LiveReadProfile struct {
	SourceSHA256    string             `json:"source_sha256"`
	ReferenceSHA256 string             `json:"reference_sha256"`
	Handlers        []LiveHandlerReads `json:"handlers"`
}
type LiveHandlerReads struct {
	SHA256  string              `json:"sha256"`
	Reads   []string            `json:"reads"`
	Effects []LiveHandlerEffect `json:"effects,omitempty"`
}
type LiveHandlerEffect struct {
	Kind      string `json:"kind"`
	ReadCount int    `json:"read_count"`
}
type LiveRead struct {
	Kind    string  `json:"kind"`
	Operand Operand `json:"operand"`
}
type LiveInstruction struct {
	PC     int        `json:"pc"`
	End    int        `json:"end"`
	Opcode int        `json:"opcode"`
	Reads  []LiveRead `json:"reads"`
}

// DisassembleLive decodes operand boundaries for the INITIAL dispatch ordering.
// It does not claim the opcode permutation is constant during execution, or
// lift these superinstructions into the older p.js instruction semantics.
func validateLiveProfile(ex *LiveExtraction, profile LiveReadProfile) error {
	if ex.SourceSHA256 != "" && profile.SourceSHA256 != ex.SourceSHA256 {
		return fmt.Errorf("live profile source identity mismatch")
	}
	if len(profile.Handlers) != len(ex.Handlers) {
		return fmt.Errorf("live profile handler count mismatch")
	}
	for i, h := range ex.Handlers {
		if fmt.Sprintf("%x", sha256.Sum256([]byte(h))) != profile.Handlers[i].SHA256 {
			return fmt.Errorf("live profile handler %d identity mismatch", i)
		}
		for _, kind := range profile.Handlers[i].Reads {
			switch kind {
			case "value", "register", "destination":
			default:
				return fmt.Errorf("handler %d has unknown reader kind", i)
			}
		}
		for _, effect := range profile.Handlers[i].Effects {
			plan := profile.Handlers[i].Reads
			n := effect.ReadCount
			switch effect.Kind {
			case "property_get":
				if n < 2 || n >= len(plan) || plan[n-2] != "value" || plan[n-1] != "value" || plan[n] != "destination" {
					return fmt.Errorf("handler %d has invalid property-get observation", i)
				}
			case "property_set":
				if n < 3 || n > len(plan) || plan[n-3] != "value" || plan[n-2] != "value" || plan[n-1] != "value" {
					return fmt.Errorf("handler %d has invalid property-set observation", i)
				}
			default:
				return fmt.Errorf("handler %d has unknown effect observation", i)
			}
		}
	}
	if ex.Program.StringTable == nil {
		return fmt.Errorf("missing live string table")
	}
	return nil
}

func liveReadOperand(words []int64, table []uint16, pc int, kind string) (Operand, int, error) {
	if pc < 0 || pc >= len(words)-1 {
		return Operand{}, pc, fmt.Errorf("truncated live operand at %d", pc)
	}
	word := int64(int32(words[pc]))
	o := Operand{PC: pc}
	next := pc + 1
	if kind == "register" || kind == "destination" {
		o.Kind = "register"
		o.Value = word >> 5
		o.Text = fmt.Sprintf("R%d", word>>5)
		return o, next, nil
	}
	if kind != "value" {
		return o, pc, fmt.Errorf("unknown live read kind %q", kind)
	}
	if word&1 != 0 {
		o.Kind = "integer"
		o.Value = word >> 1
		o.Text = strconv.FormatInt(word>>1, 10)
		return o, next, nil
	}
	switch word {
	case 14:
		if next+1 >= len(words)-1 {
			return o, pc, fmt.Errorf("truncated live string operand")
		}
		length, offset := int(words[next]), int(words[next+1])
		if length < 0 || offset < 0 || offset > len(table) || length > len(table)-offset {
			return o, pc, fmt.Errorf("live string operand out of bounds at %d", pc)
		}
		s := UTF16String(table[offset : offset+length])
		o.Kind = "string"
		o.Value = s
		o.Text = quoteUTF16(s)
		next += 2
	case 26:
		if next+1 >= len(words)-1 {
			return o, pc, fmt.Errorf("truncated live double operand")
		}
		v := math.Float64frombits(uint64(uint32(words[next]))<<32 | uint64(uint32(words[next+1])))
		o.Kind = "number"
		o.Text = Number(v).Source()
		if !math.IsNaN(v) && !math.IsInf(v, 0) {
			o.Value = v
		}
		next += 2
	case 2:
		o.Kind = "boolean"
		o.Value = true
		o.Text = "true"
	case 8:
		o.Kind = "boolean"
		o.Value = false
		o.Text = "false"
	case 20:
		o.Kind = "null"
		o.Text = "null"
	case 44:
		o.Kind = "undefined"
		o.Text = "undefined"
	default:
		o.Kind = "register"
		o.Value = word >> 5
		o.Text = fmt.Sprintf("R%d", word>>5)
	}
	return o, next, nil
}

func DisassembleLive(ex *LiveExtraction, profile LiveReadProfile) ([]LiveInstruction, error) {
	if err := validateLiveProfile(ex, profile); err != nil {
		return nil, err
	}
	words := ex.Program.Ints
	table := UTF16Units(*ex.Program.StringTable)
	result := []LiveInstruction{}
	for pc := 0; pc < len(words)-1; {
		op := int(words[pc])
		if op < 0 || op >= len(profile.Handlers) {
			return result, fmt.Errorf("initial dispatch opcode %d out of range at PC %d", op, pc)
		}
		in := LiveInstruction{PC: pc, Opcode: op, Reads: []LiveRead{}}
		next := pc + 1
		for _, kind := range profile.Handlers[op].Reads {
			o, end, err := liveReadOperand(words, table, next, kind)
			if err != nil {
				return result, err
			}
			in.Reads = append(in.Reads, LiveRead{Kind: kind, Operand: o})
			next = end
		}
		in.End = next
		result = append(result, in)
		pc = next
	}
	return result, nil
}
