package vm

import (
	"fmt"
	"sort"
	"strings"
)

// Function is a VM function recovered from a closure entry (op59) or the
// bootstrap entry. Frame/closure/try semantics used here were observed by
// running the original U/X/D/h code (see cmd/vmtool frames).
type Function struct {
	Entry        int      `json:"entry"`
	Name         string   `json:"name,omitempty"`
	Length       *int64   `json:"length,omitempty"`
	DefinedAt    []int    `json:"defined_at,omitempty"`
	Parent       *int     `json:"parent,omitempty"`
	Instructions []int    `json:"instructions"`
	Blocks       []int    `json:"blocks"`
	Children     []int    `json:"children,omitempty"`
	Declares     []int64  `json:"declares,omitempty"`
	Catch        []int    `json:"catch,omitempty"`
	Finally      []int    `json:"finally,omitempty"`
	Calls        int      `json:"calls"`
	Unresolved   []string `json:"unresolved,omitempty"`
}

// BootstrapEntry is the first PC of h(): word 0 is the HALT trampoline that
// natively invoked closures return through.
const BootstrapEntry = 1

func intTarget(op Operand) (int, bool) {
	v, ok := op.Value.(int64)
	return int(v), ok && op.Kind == "integer"
}

func terminal(op int) bool { return op == 65 || op == 67 || op == 72 || op == 74 || op == 85 }

// successors are intra-function edges. Catch/finally addresses become edges
// from the instruction that installs them because D/X may transfer there
// from any later instruction of the same frame.
func successors(in Instruction) (out []int, dynamic string) {
	add := func(j int) {
		if t, ok := intTarget(in.Operands[j]); ok {
			out = append(out, t)
		} else if in.Operands[j].Kind != "null" {
			dynamic = fmt.Sprintf("%d: %s target %s", in.PC, in.Name, in.Operands[j].Text)
		}
	}
	switch in.Opcode {
	case 74:
		add(0)
	case 83, 86:
		add(1)
	case 1, 4:
		add(0)
	}
	if !terminal(in.Opcode) {
		out = append(out, in.End)
	}
	return out, dynamic
}

// RecoverFunctions partitions decoded code into VM functions.
func RecoverFunctions(ins []Instruction) []Function {
	index := make(map[int]int, len(ins))
	for k, in := range ins {
		index[in.PC] = k
	}
	if len(ins) == 0 {
		return []Function{}
	}
	entry := BootstrapEntry
	if _, ok := index[entry]; !ok {
		// Replacement programs and selected ranges need a real decoded
		// entry, rather than an empty synthetic function at word 1.
		entry = ins[0].PC
	}
	fns := map[int]*Function{entry: {Entry: entry}}
	for _, in := range ins {
		if in.Opcode != 59 {
			continue
		}
		entry, ok := intTarget(in.Operands[0])
		if !ok {
			continue
		}
		f := fns[entry]
		if f == nil {
			f = &Function{Entry: entry}
			fns[entry] = f
		}
		f.DefinedAt = append(f.DefinedAt, in.PC)
		if s, ok := in.Operands[1].Value.(string); ok && f.Name == "" {
			f.Name = s
		}
		if n, ok := in.Operands[2].Value.(int64); ok {
			f.Length = &n
		}
	}
	owner := map[int]int{}
	for _, f := range fns {
		seen := map[int]bool{}
		leaders := map[int]bool{f.Entry: true}
		work := []int{f.Entry}
		for len(work) > 0 {
			pc := work[len(work)-1]
			work = work[:len(work)-1]
			k, ok := index[pc]
			if seen[pc] || !ok {
				continue
			}
			seen[pc] = true
			in := ins[k]
			next, dyn := successors(in)
			if dyn != "" {
				f.Unresolved = append(f.Unresolved, dyn)
			}
			for _, t := range next {
				if t != in.End || terminal(in.Opcode) || in.Opcode == 83 || in.Opcode == 86 {
					leaders[t] = true
				}
				if in.Opcode == 83 || in.Opcode == 86 {
					leaders[in.End] = true
				}
			}
			switch in.Opcode {
			case 1:
				if t, ok := intTarget(in.Operands[0]); ok {
					f.Finally = append(f.Finally, t)
				}
			case 4:
				if t, ok := intTarget(in.Operands[0]); ok {
					f.Catch = append(f.Catch, t)
				}
			case 5, 10, 19, 34, 42:
				if n, ok := in.Operands[0].Value.(int64); ok && in.Operands[0].Kind == "integer" {
					f.Declares = append(f.Declares, n)
				}
			case 6, 29, 55, 66, 69:
				f.Calls++
			}
			work = append(work, next...)
		}
		for pc := range seen {
			f.Instructions = append(f.Instructions, pc)
			if _, taken := owner[pc]; !taken || f.Entry > owner[pc] {
				owner[pc] = f.Entry
			}
		}
		for pc := range leaders {
			if seen[pc] {
				f.Blocks = append(f.Blocks, pc)
			}
		}
		sort.Ints(f.Instructions)
		sort.Ints(f.Blocks)
		f.Declares = uniq64(f.Declares)
		f.Catch, f.Finally = uniq(f.Catch), uniq(f.Finally)
	}
	// Parent: the function whose body contains the op59 that creates it.
	// Closures capture the creating frame's scope (frame.o[1]) as m.
	for _, f := range fns {
		for _, at := range f.DefinedAt {
			best := -1
			for _, g := range fns {
				if g != f && contains(g.Instructions, at) && (best < 0 || len(g.Instructions) < len(fns[best].Instructions)) {
					best = g.Entry
				}
			}
			if best >= 0 && f.Parent == nil {
				p := best
				f.Parent = &p
				fns[best].Children = append(fns[best].Children, f.Entry)
			}
		}
	}
	out := make([]Function, 0, len(fns))
	for _, f := range fns {
		f.Children = uniq(f.Children)
		out = append(out, *f)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Entry < out[b].Entry })
	return out
}

func contains(s []int, v int) bool {
	k := sort.SearchInts(s, v)
	return k < len(s) && s[k] == v
}
func uniq(s []int) []int {
	sort.Ints(s)
	out := s[:0]
	for k, v := range s {
		if k == 0 || v != s[k-1] {
			out = append(out, v)
		}
	}
	return out
}
func uniq64(s []int64) []int64 {
	sort.Slice(s, func(a, b int) bool { return s[a] < s[b] })
	out := s[:0]
	for k, v := range s {
		if k == 0 || v != s[k-1] {
			out = append(out, v)
		}
	}
	return out
}

func fnName(f *Function) string {
	if f.Entry == BootstrapEntry {
		return "main"
	}
	return fmt.Sprintf("f%d", f.Entry)
}

// Decompile renders each recovered function as structured pseudo-JavaScript.
// Original PCs are retained on statements and on comments for instructions
// absorbed into an expression or a fall-through edge.
func Decompile(ins []Instruction, fns []Function) string {
	index := make(map[int]int, len(ins))
	for k, in := range ins {
		index[in.PC] = k
	}
	byEntry := map[int]*Function{}
	for k := range fns {
		byEntry[fns[k].Entry] = &fns[k]
	}
	operandPC := map[int]int{}
	scopeBefore := map[int]map[int]map[int64]bool{}
	managedSlots := map[int]map[int64]bool{}
	for _, in := range ins {
		for _, op := range in.Operands {
			operandPC[op.PC] = in.PC
		}
	}
	for _, f := range byEntry {
		scopeBefore[f.Entry] = definiteScopeSlots(f, ins, index)
		managedSlots[f.Entry] = runtimeScopeSlots(f, ins, index)
	}
	slotName := func(f *Function, op Operand, own bool) string {
		n, ok := op.Value.(int64)
		if ok && op.Kind == "integer" && !managedSlots[f.Entry][n] && (own || scopeBefore[f.Entry][operandPC[op.PC]][n]) {
			return fmt.Sprintf("v%d", n)
		}
		if own {
			return "scope[" + op.Text + "]"
		}
		return "scope_chain.get(" + op.Text + ")"
	}
	var b strings.Builder
	for k := range fns {
		f := &fns[k]
		params := []string{}
		if f.Length != nil {
			for p := int64(0); p < *f.Length && p < 16; p++ {
				params = append(params, fmt.Sprintf("R%d", p+4))
			}
		}
		fmt.Fprintf(&b, "\n// entry %d", f.Entry)
		if f.Name != "" {
			fmt.Fprintf(&b, ", name %q", f.Name)
		}
		if f.Parent != nil {
			fmt.Fprintf(&b, ", closes over %s", fnName(byEntry[*f.Parent]))
		}
		if len(f.DefinedAt) > 0 {
			fmt.Fprintf(&b, ", created at %v", f.DefinedAt)
		}
		fmt.Fprintf(&b, "\nfunction %s(%s) { // R3 = arguments, this = frame.h\n", fnName(f), strings.Join(params, ", "))
		if len(f.Declares) > 0 {
			vars := []string{}
			for _, d := range f.Declares {
				if !managedSlots[f.Entry][d] {
					vars = append(vars, fmt.Sprintf("v%d", d))
				}
			}
			if len(vars) > 0 {
				fmt.Fprintf(&b, "  var %s;\n", strings.Join(vars, ", "))
			}
		}
		blocks := map[int]bool{}
		for _, pc := range f.Blocks {
			blocks[pc] = true
		}
		order := f.Instructions
		next := map[int]int{}
		for j := 0; j+1 < len(order); j++ {
			next[order[j]] = order[j+1]
		}
		// Pass 1: a jump to the instruction printed next is a no-op.
		dropped := map[int]bool{}
		for _, pc := range order {
			in := ins[index[pc]]
			if t, ok := intTarget(firstOr(in.Operands)); ok && in.Opcode == 74 && next[pc] == t {
				dropped[pc] = true
			}
		}
		// Pass 2: inline a temp defined by A and read exactly once by the
		// next instruction B in the same block, when the temp is dead after
		// B and not live into any catch/finally handler. A must not touch
		// frames or registers (calls, closures, control).
		live := liveOut(f, ins, index)
		// Decide backward so later decisions are known; A may skip over
		// instructions already inlined into the same reader when the
		// reordering cannot change observable side-effect order.
		target := map[int]int{}
		for j := len(order) - 1; j >= 0; j-- {
			in := ins[index[order[j]]]
			if in.Dest == nil || *in.Dest < 4 || !inlinable(in.Opcode) {
				continue
			}
			d := *in.Dest
			for k := j + 1; k < len(order); k++ {
				bpc := order[k]
				b := ins[index[bpc]]
				if blocks[bpc] {
					break
				}
				if n := uses(b, d); n > 0 {
					if n == 1 && !live[bpc][d] && canInlineAt(in, b) {
						between := order[j+1 : k]
						ok := true
						for _, c := range between {
							crossed := ins[index[c]]
							if !freelyReorderable(in) || !freelyReorderable(crossed) || (crossed.Dest != nil && uses(in, *crossed.Dest) > 0) {
								ok = false
							}
						}
						if ok {
							target[order[j]] = bpc
						}
					}
					break
				}
				if _, ok := target[bpc]; !ok || (b.Dest != nil && *b.Dest == d) {
					break
				}
			}
		}
		inlined := map[int]string{}
		subst := map[int]map[int64]string{}
		for _, pc := range order {
			t, ok := target[pc]
			if !ok {
				continue
			}
			in := ins[index[pc]]
			rhs := rhsJS(in, f, slotName, subst[pc])
			if subst[t] == nil {
				subst[t] = map[int64]string{}
			}
			subst[t][*in.Dest] = wrap(rhs)
			inlined[pc] = rhs
		}
		targeted := map[int]bool{f.Entry: true}
		for _, pc := range order {
			in := ins[index[pc]]
			if dropped[pc] {
				continue
			}
			for _, t := range func() []int { s, _ := successors(in); return s }() {
				if t != in.End || terminal(in.Opcode) {
					targeted[t] = true
				}
			}
			if in.Opcode == 83 || in.Opcode == 86 {
				t, _ := intTarget(in.Operands[1])
				targeted[t] = true
			}
		}
		for _, pc := range order {
			in := ins[index[pc]]
			if blocks[pc] && targeted[pc] {
				fmt.Fprintf(&b, " L%d:\n", pc)
			}
			if dropped[pc] {
				fmt.Fprintf(&b, "  // %d %s: fall-through edge\n", pc, in.Name)
				continue
			}
			if inlined[pc] != "" {
				fmt.Fprintf(&b, "  // %d %s: expression used at %d\n", pc, in.Name, target[pc])
				continue
			}
			line := liftJS(substitute(in, subst[pc]), f, slotName)
			fmt.Fprintf(&b, "  %-60s // %d %s\n", line, pc, in.Name)
		}
		b.WriteString("}\n")
	}
	covered := map[int]bool{}
	for _, f := range fns {
		for _, pc := range f.Instructions {
			covered[pc] = true
		}
	}
	for _, in := range ins {
		if !covered[in.PC] {
			fmt.Fprintf(&b, "// %d %s: outside recovered functions; %s\n", in.PC, in.Name, in.Pseudo)
		}
	}
	return b.String()
}

func firstOr(ops []Operand) Operand {
	if len(ops) == 0 {
		return Operand{}
	}
	return ops[0]
}

func inlinable(op int) bool {
	switch op {
	case 1, 4, 5, 10, 14, 18, 19, 28, 34, 42, 55, 59, 65, 67, 72, 74, 83, 85, 86:
		return false
	}
	return true
}

func regUse(op Operand, r int64) bool {
	v, ok := op.Value.(int64)
	return op.Kind == "register" && ok && v == r
}

func uses(in Instruction, r int64) int {
	n := 0
	for _, op := range in.Operands {
		if regUse(op, r) {
			n++
		}
	}
	return n
}

func substitute(in Instruction, s map[int64]string) Instruction {
	if len(s) == 0 {
		return in
	}
	ops := append([]Operand(nil), in.Operands...)
	for j, op := range ops {
		if v, ok := op.Value.(int64); ok && op.Kind == "register" && s[v] != "" {
			ops[j].Text = s[v]
		}
	}
	in.Operands = ops
	in.Simplified = ""
	return in
}

func rhsJS(in Instruction, f *Function, slot func(*Function, Operand, bool) string, s map[int64]string) string {
	in = substitute(in, s)
	if in.Simplified != "" {
		if k := strings.Index(in.Simplified, " = "); k >= 0 {
			return in.Simplified[k+3:]
		}
	}
	text := liftJS(in, f, slot)
	text = strings.TrimSuffix(strings.TrimPrefix(text, fmt.Sprintf("R%d = ", *in.Dest)), ";")
	return text
}

// liveOut computes registers live after each instruction of f. Registers
// live into any catch/finally handler are treated as live everywhere,
// because D/X can enter a handler from any instruction of the frame.
func liveOut(f *Function, ins []Instruction, index map[int]int) map[int]map[int64]bool {
	in := map[int]map[int64]bool{}
	out := map[int]map[int64]bool{}
	handlers := append(append([]int{}, f.Catch...), f.Finally...)
	for changed := true; changed; {
		changed = false
		always := map[int64]bool{}
		for _, h := range handlers {
			for r := range in[h] {
				always[r] = true
			}
		}
		for k := len(f.Instructions) - 1; k >= 0; k-- {
			pc := f.Instructions[k]
			x := ins[index[pc]]
			o := map[int64]bool{}
			for r := range always {
				o[r] = true
			}
			succ, _ := successors(x)
			for _, s := range succ {
				for r := range in[s] {
					o[r] = true
				}
			}
			i := map[int64]bool{}
			for r := range o {
				i[r] = true
			}
			if x.Dest != nil {
				delete(i, *x.Dest)
			}
			for _, op := range x.Operands {
				if v, ok := op.Value.(int64); ok && op.Kind == "register" {
					i[v] = true
				}
			}
			if !sameRegisters(i, in[pc]) || !sameRegisters(o, out[pc]) {
				changed = true
			}
			in[pc], out[pc] = i, o
		}
	}
	return out
}

func liftJS(in Instruction, f *Function, slot func(*Function, Operand, bool) string) string {
	arg := func(j int) string {
		if j < len(in.Operands) {
			return in.Operands[j].Text
		}
		return "?"
	}
	set := func(s string) string {
		if in.Dest != nil {
			return fmt.Sprintf("R%d = %s;", *in.Dest, s)
		}
		return s + ";"
	}
	label := func(j int) string {
		if t, ok := intTarget(in.Operands[j]); ok {
			return fmt.Sprintf("L%d", t)
		}
		return "*" + arg(j)
	}
	switch in.Opcode {
	case 0:
		return set(member(arg(0), in.Operands[1]))
	case 39:
		return set(member("window", in.Operands[0]))
	case 37:
		return member(arg(0), in.Operands[1]) + " = " + arg(2) + ";"
	case 56:
		return set(slot(f, in.Operands[0], false))
	case 28:
		binding := slot(f, in.Operands[0], false)
		if strings.HasPrefix(binding, "scope_chain.get(") {
			return "scope_chain.set(" + arg(0) + ", " + arg(1) + ");"
		}
		return binding + " = " + arg(1) + ";"
	case 19:
		return slot(f, in.Operands[0], true) + " = " + arg(1) + "; // declare"
	case 10:
		return slot(f, in.Operands[0], true) + " = undefined; // declare"
	case 5:
		return slot(f, in.Operands[0], true) + " = " + fnName(f) + "; // callee self-reference"
	case 55:
		return fmt.Sprintf("R2 = %s.apply(%s, %s); // VM closure => new frame, else native", arg(1), arg(0), arg(2))
	case 59:
		entry, _ := intTarget(in.Operands[0])
		return set(fmt.Sprintf("f%d /* closure */", entry))
	case 74:
		return "goto " + label(0) + ";"
	case 83:
		return "if (" + arg(0) + ") goto " + label(1) + ";"
	case 86:
		return "if (!" + arg(0) + ") goto " + label(1) + ";"
	case 4:
		if in.Operands[0].Kind == "null" {
			return "catch_handler = none;"
		}
		return "catch_handler = " + label(0) + "; // try {"
	case 1:
		if in.Operands[0].Kind == "null" {
			return "finally_handler = none;"
		}
		return "finally_handler = " + label(0) + "; // try {"
	case 65:
		return "return " + arg(0) + ";"
	case 67:
		return "return;"
	case 85:
		return "throw " + arg(0) + ";"
	case 72:
		return "halt;"
	}
	if in.Simplified != "" {
		return in.Simplified + "; // folded: " + Pseudo(in)
	}
	return Pseudo(in) + ";"
}

func isIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		if !(c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// member renders obj[key] as obj.key when key is an identifier literal.
func member(obj string, key Operand) string {
	if s, ok := key.Value.(string); ok && key.Kind == "string" && isIdent(s) {
		return obj + "." + s
	}
	return obj + "[" + key.Text + "]"
}

// wrap parenthesizes an inlined expression unless it is a single atom.
func wrap(s string) string {
	atom := true
	depth := 0
	inStr := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inStr:
			if c == '\\' {
				i++
			} else if c == '"' {
				inStr = false
			}
		case c == '"':
			inStr = true
		case c == '(' || c == '[':
			depth++
		case c == ')' || c == ']':
			depth--
		case depth == 0 && !(c == '_' || c == '$' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'):
			atom = false
		}
	}
	if atom {
		return s
	}
	return "(" + s + ")"
}
