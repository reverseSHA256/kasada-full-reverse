package vm

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Program struct {
	Ints        []int64 `json:"ints"`
	StringTable *string `json:"string_table,omitempty"`
	LegacyTable *string `json:"P_Q,omitempty"`
}
type Image struct {
	Program  Program
	Table    string
	Units    []uint16
	Handlers []Handler
	Hashes   map[string]string
	CodeEnd  int
}

func ParseProgram(data []byte) (Program, error) {
	var p Program
	if len(data) == 0 {
		return p, fmt.Errorf("empty program")
	}
	var raw json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return p, err
	}
	if raw[0] == '[' {
		if err := json.Unmarshal(raw, &p.Ints); err != nil {
			return p, err
		}
	} else {
		// Saved extraction artifacts include descriptive metadata. Preserve
		// ParseProgram's historical tolerance here; HTTP's direct Program
		// decoding remains strict about unknown request fields.
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return p, err
		}
		for name := range fields {
			if !strings.EqualFold(name, "ints") && !strings.EqualFold(name, "string_table") && !strings.EqualFold(name, "P_Q") {
				delete(fields, name)
			}
		}
		canonical, err := json.Marshal(fields)
		if err != nil {
			return p, err
		}
		if err := json.Unmarshal(canonical, &p); err != nil {
			return p, err
		}
	}
	if len(p.Ints) == 0 {
		return p, fmt.Errorf("program must contain a nonempty ints array")
	}
	if p.LegacyTable != nil {
		if p.StringTable != nil && *p.StringTable != *p.LegacyTable {
			return p, fmt.Errorf("P_Q and string_table differ")
		}
		p.StringTable = p.LegacyTable
	}
	for pc, n := range p.Ints {
		if n < math.MinInt32 || n > math.MaxUint32 {
			return p, fmt.Errorf("word %d outside JavaScript 32-bit word range", pc)
		}
	}
	return p, nil
}

func Load(dir string) (*Image, error) {
	files := map[string][]byte{}
	hashes := map[string]string{}
	for _, name := range []string{"p.js", "program_bytecode.json", "string_table.txt", "handlers.json", "vm_section.js"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		files[name] = data
		hashes[name] = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	p, err := ParseProgram(files["program_bytecode.json"])
	if err != nil {
		return nil, err
	}
	table := string(files["string_table.txt"])
	if p.StringTable != nil && *p.StringTable != table {
		if strings.ReplaceAll(table, "\r\n", "\n") != *p.StringTable {
			return nil, fmt.Errorf("embedded and external string tables differ beyond CRLF conversion")
		}
		table = *p.StringTable
	}
	var expected []string
	if err = json.Unmarshal(files["handlers.json"], &expected); err != nil {
		return nil, err
	}
	handlers, err := BuildHandlers(string(files["vm_section.js"]), expected)
	if err != nil {
		return nil, err
	}
	if _, err = BuildHandlers(string(files["p.js"]), expected); err != nil {
		return nil, fmt.Errorf("p.js: %w", err)
	}
	extracted, err := ExtractScript(string(files["p.js"]))
	if err != nil {
		return nil, err
	}
	if len(extracted.Program.Ints) != len(p.Ints) {
		return nil, fmt.Errorf("p.js and saved program word counts differ")
	}
	for pc, n := range p.Ints {
		if int32(n) != int32(extracted.Program.Ints[pc]) {
			return nil, fmt.Errorf("p.js and saved program differ at word %d", pc)
		}
	}
	if *extracted.Program.StringTable != table {
		return nil, fmt.Errorf("p.js and saved string table differ")
	}
	// The original bootstrap uses the last word to locate the string table.
	// It remains in the spliced program as data, outside the final HALT.
	codeEnd := len(p.Ints) - 1
	if p.Ints[codeEnd-1] != 72 {
		return nil, fmt.Errorf("unexpected VM code/trailer boundary")
	}
	return &Image{Program: p, Table: table, Units: UTF16Units(table), Handlers: handlers, Hashes: hashes, CodeEnd: codeEnd}, nil
}

func (i *Image) WithProgram(p Program) *Image {
	table := i.Table
	if p.StringTable != nil {
		table = *p.StringTable
	}
	return &Image{Program: p, Table: table, Units: UTF16Units(table), Handlers: i.Handlers, Hashes: i.Hashes, CodeEnd: len(p.Ints)}
}

type Operand struct {
	PC    int    `json:"pc"`
	Kind  string `json:"kind"`
	Text  string `json:"text"`
	Value any    `json:"value,omitempty"`
}
type Instruction struct {
	PC         int       `json:"pc"`
	End        int       `json:"end"`
	Opcode     int       `json:"opcode"`
	Name       string    `json:"name"`
	Operands   []Operand `json:"operands"`
	Dest       *int64    `json:"dest,omitempty"`
	Pseudo     string    `json:"pseudo"`
	Simplified string    `json:"simplified,omitempty"`
}

func (i *Image) operand(pc int, register bool) (Operand, int, error) {
	bad := func(s string) (Operand, int, error) { return Operand{}, pc, fmt.Errorf("operand at %d: %s", pc, s) }
	if pc >= len(i.Program.Ints) {
		return bad("truncated")
	}
	a := int64(int32(i.Program.Ints[pc]))
	op := Operand{PC: pc}
	next := pc + 1
	if register {
		op.Kind = "register"
		op.Value = a >> 5
		op.Text = fmt.Sprintf("R%d", a>>5)
		return op, next, nil
	}
	if a&1 != 0 {
		op.Kind = "integer"
		op.Value = a >> 1
		op.Text = strconv.FormatInt(a>>1, 10)
		return op, next, nil
	}
	switch a {
	case 4:
		if next+1 >= len(i.Program.Ints) {
			return bad("truncated double")
		}
		bits := uint64(uint32(i.Program.Ints[next]))<<32 | uint64(uint32(i.Program.Ints[next+1]))
		value := math.Float64frombits(bits)
		op.Kind = "number"
		op.Text = Number(value).Source()
		if !math.IsNaN(value) && !math.IsInf(value, 0) {
			op.Value = value
		}
		next += 2
	case 30:
		if next+1 >= len(i.Program.Ints) {
			return bad("truncated string")
		}
		length, offset := i.Program.Ints[next], i.Program.Ints[next+1]
		if length < 0 || offset < 0 || offset > int64(len(i.Units)) || length > int64(len(i.Units))-offset {
			return bad("string slice out of bounds")
		}
		value := UTF16String(i.Units[offset : offset+length])
		op.Kind = "string"
		op.Value = value
		op.Text = quoteUTF16(value)
		next += 2
	case 40:
		op.Kind = "null"
		op.Text = "null"
	case 16:
		op.Kind = "boolean"
		op.Value = false
		op.Text = "false"
	case 20:
		op.Kind = "boolean"
		op.Value = true
		op.Text = "true"
	case 26:
		op.Kind = "undefined"
		op.Text = "undefined"
	default:
		op.Kind = "register"
		op.Value = a >> 5
		op.Text = fmt.Sprintf("R%d", a>>5)
	}
	return op, next, nil
}

func (i *Image) Decode(pc int) (Instruction, error) {
	if pc < 0 || pc >= len(i.Program.Ints) {
		return Instruction{}, fmt.Errorf("PC %d out of bounds", pc)
	}
	raw := i.Program.Ints[pc]
	if raw < 0 || raw >= int64(len(i.Handlers)) {
		return Instruction{}, fmt.Errorf("invalid opcode %d at %d", raw, pc)
	}
	h := i.Handlers[raw]
	in := Instruction{PC: pc, Opcode: int(raw), Name: h.Name, Operands: []Operand{}}
	next := pc + 1
	for _, kind := range h.Reads {
		op, end, err := i.operand(next, kind == "register")
		if err != nil {
			return in, fmt.Errorf("%s at %d: %w", h.Name, pc, err)
		}
		in.Operands = append(in.Operands, op)
		next = end
	}
	if h.Store {
		if next >= len(i.Program.Ints) {
			return in, fmt.Errorf("missing destination at %d", pc)
		}
		d := int64(int32(i.Program.Ints[next])) >> 5
		in.Dest = &d
		next++
	}
	in.End = next
	in.Pseudo = Pseudo(in)
	in.Simplified, _ = FoldLiteral(in)
	return in, nil
}

func (i *Image) Disassemble(start, end int) ([]Instruction, error) {
	if start < 0 || end <= start || end > len(i.Program.Ints) {
		return nil, fmt.Errorf("invalid range [%d,%d) for %d words", start, end, len(i.Program.Ints))
	}
	result := []Instruction{}
	for pc := 0; pc < end; {
		in, err := i.Decode(pc)
		if err != nil {
			return nil, err
		}
		if in.End > end {
			return nil, fmt.Errorf("instruction at %d crosses range end %d", pc, end)
		}
		if pc < start && in.End > start {
			return nil, fmt.Errorf("start %d is inside instruction at %d", start, pc)
		}
		if pc >= start {
			result = append(result, in)
		}
		pc = in.End
	}
	return result, nil
}
