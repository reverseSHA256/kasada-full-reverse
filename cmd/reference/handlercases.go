package main

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// Handler cases run every primitive handler through the ORIGINAL U on
// Go-assembled bytecode. The expected value is computed in Go from the Go
// decoder's operands and vm.EvalPure, so a mismatch in reader order, tagged
// decoding (G), or operator semantics fails the differential check.

// handlerStrings are appended to the experiment string table.
var handlerStrings = []string{"3", "7", "30", " 12 ", "0x1f", "abc", "x", "1e3", "-0", "Infinity", "0", "map", "{", "mark", "wrap", "next", "stop", "resolve", "then", "prev", "catch", "finish", "abrupt", "return", "async", "awrap", "sent", "throw", "finally", "reject"}

var frameTable = func() string { return "gotargclength" + strings.Join(handlerStrings, "") }()

func tableString(s string) (str, bool) {
	if s == "" {
		return str{0, 0}, true
	}
	off := len("gotargclength")
	for _, h := range handlerStrings {
		if h == s {
			return str{int64(len(utf16.Encode([]rune(s)))), int64(off)}, true
		}
		off += len(h)
	}
	return str{}, false
}

var (
	negZero   = vm.Number(math.Copysign(0, -1))
	nan       = vm.Number(math.NaN())
	posInf    = vm.Number(math.Inf(1))
	n         = func(f float64) vm.Value { return vm.Number(f) }
	s         = vm.String
	binInputs = [][2]vm.Value{
		{n(7), n(3)}, {n(3), n(7)}, {n(3), n(3)}, {s("3"), n(3)}, {n(3), s("3")}, {s("7"), s("30")},
		{n(-1), n(33)}, {n(-8), n(1)}, {n(1), n(0)}, {n(-1), n(0)}, {n(0), n(0)}, {negZero, n(1)},
		{n(5), negZero}, {vm.Null(), vm.Undefined()}, {vm.Undefined(), vm.Null()}, {vm.Null(), n(0)},
		{vm.Bool(true), n(1)}, {s(""), n(0)}, {nan, nan}, {n(1e21), n(1)}, {n(-5), n(2)}, {n(5.5), n(2)},
		{n(2147483648), n(1)}, {n(-2147483649), n(0)}, {s(" 12 "), s("0x1f")}, {s("abc"), n(1)},
		{posInf, vm.Number(math.Inf(-1))}, {vm.Bool(false), s("x")}, {n(-5), n(0)}, {s("0"), vm.Bool(false)},
	}
	unaryInputs = []vm.Value{n(0), negZero, n(1), n(-1), s(""), s("0"), s(" 12 "), s("0x1f"), s("1e3"),
		s("abc"), vm.Null(), vm.Undefined(), vm.Bool(true), vm.Bool(false), nan, posInf, n(2147483648),
		n(4294967295), n(-2147483649), s("-0"), s("Infinity"), n(5.5)}
)

// literal encodes v as a tagged operand word sequence for G.
func literal(v vm.Value) (word, bool) {
	switch v.Kind {
	case vm.KindNumber:
		f := v.Num
		if f == math.Trunc(f) && math.Abs(f) < 1<<29 && !(f == 0 && math.Signbit(f)) {
			return lit(int64(f)), true
		}
		return dbl(f), true
	case vm.KindString:
		return tableString(v.Str)
	case vm.KindNull:
		return tagNull, true
	case vm.KindUndefined:
		return tagUndefined, true
	case vm.KindBoolean:
		if v.Bool {
			return raw(20), true
		}
		return raw(16), true
	}
	return nil, false
}

// jsonValue encodes v for the harness's resolve(): JSON cannot carry -0,
// NaN, Infinity or undefined.
func jsonValue(v vm.Value) any {
	switch v.Kind {
	case vm.KindUndefined:
		return map[string]any{"undef": true}
	case vm.KindNull:
		return nil
	case vm.KindBoolean:
		return v.Bool
	case vm.KindString:
		return v.Str
	}
	if math.IsNaN(v.Num) || math.IsInf(v.Num, 0) || (v.Num == 0 && math.Signbit(v.Num)) {
		return map[string]any{"num": v.Source()}
	}
	return v.Num
}

func gojaUnsafe(vals ...vm.Value) bool {
	for _, v := range vals {
		if v.Kind == vm.KindNumber && ((v.Num == 0 && math.Signbit(v.Num)) || math.Abs(v.Num) >= 1<<63) {
			return true
		}
	}
	return false
}

func handlerCases(image *vm.Image) ([]frameCase, error) {
	var out []frameCase
	for _, op := range vm.PureOpcodes() {
		reads := image.Handlers[op].Reads
		var inputs [][]vm.Value
		if len(reads) == 1 {
			for _, v := range unaryInputs {
				inputs = append(inputs, []vm.Value{v})
			}
		} else {
			for _, p := range binInputs {
				inputs = append(inputs, []vm.Value{p[0], p[1]})
			}
		}
		for k, in := range inputs {
			a := newAsm()
			a.op(opHalt).label("main")
			init := map[string]any{}
			regs := map[int64]vm.Value{}
			args := []word{}
			tagged := false
			for j, kind := range reads {
				// Tagged slots alternate literal / register so both G paths run.
				if kind == "value" && k%2 == 0 {
					if w, ok := literal(in[j]); ok {
						args = append(args, w)
						tagged = true
						continue
					}
				}
				r := int64(5 + j)
				regs[r] = in[j]
				init[strconv.FormatInt(r, 10)] = jsonValue(in[j])
				args = append(args, reg(r))
			}
			args = append(args, reg(10))
			a.op(op, args...).op(opHalt)
			words, err := a.build()
			if err != nil {
				return nil, err
			}
			table := frameTable
			ins, err := image.WithProgram(vm.Program{Ints: words, StringTable: &table}).Decode(1)
			if err != nil {
				return nil, fmt.Errorf("op%d case %d: %w", op, k, err)
			}
			operands := make([]vm.Value, len(ins.Operands))
			for j, o := range ins.Operands {
				v, ok := image.WithProgram(vm.Program{Ints: words, StringTable: &table}).OperandValue(o)
				if !ok {
					v = regs[o.Value.(int64)]
				}
				operands[j] = v
			}
			want, ok := vm.EvalPure(op, operands)
			if !ok {
				return nil, fmt.Errorf("op%d not pure", op)
			}
			parts := make([]string, len(in))
			for j, v := range in {
				parts[j] = v.Source()
			}
			out = append(out, frameCase{
				Name:          fmt.Sprintf("op%d_%s(%s)", op, image.Handlers[op].Name, strings.Join(parts, ",")),
				Words:         words,
				Labels:        a.labels,
				Init:          init,
				Expect:        map[string]any{"R10": jsonValue(want)},
				Note:          "Go decoder + vm.EvalPure vs original handler through U",
				Opcode:        op,
				TaggedLiteral: tagged,
				GojaUnsafe:    gojaUnsafe(append(in, want)...),
			})
		}
	}
	return out, nil
}

func allFrameCases(image *vm.Image) ([]frameCase, error) {
	cases, err := frameCases()
	if err != nil {
		return nil, err
	}
	more, err := handlerCases(image)
	if err != nil {
		return nil, err
	}
	objects, err := objectCases()
	if err != nil {
		return nil, err
	}
	research, err := researchCases()
	if err != nil {
		return nil, err
	}
	return append(append(append(cases, more...), objects...), research...), nil
}

// objectCases cover the handlers EvalPure does not model (objects, calls,
// environment loads, jumps). Expected values are ECMAScript facts, checked
// against the original handler bodies through U and the real dispatch Proxy.
func objectCases() ([]frameCase, error) {
	g := func(path string) map[string]any { return map[string]any{"global": path} }
	undef := map[string]any{"undef": true}
	x, _ := tableString("x")
	abc, _ := tableString("abc")
	mapKey, _ := tableString("map")
	lb, _ := tableString("{")
	key := func(s string) str { k, _ := tableString(s); return k }
	type spec struct {
		name, note string
		init       map[string]any
		expect     map[string]any
		body       func(a *asm)
	}
	specs := []spec{
		{"op6_call2", "v(i,r): fn and both arguments through the tagged reader", map[string]any{"5": g("Math.max")},
			map[string]any{"R10": 9}, func(a *asm) { a.op(6, reg(5), lit(3), lit(9), reg(10)) }},
		{"op29_call3", "v(i,r,o)", map[string]any{"5": g("Math.max")},
			map[string]any{"R10": 9}, func(a *asm) { a.op(29, reg(5), lit(3), lit(9), lit(4), reg(10)) }},
		{"op66_call1", "v(i)", map[string]any{"5": g("String")},
			map[string]any{"R10": "5"}, func(a *asm) { a.op(66, reg(5), lit(5), reg(10)) }},
		{"op8_in_true", "e(n) in o(n): key is tagged, object is a raw register", map[string]any{"5": map[string]any{"x": 1}},
			map[string]any{"R10": true}, func(a *asm) { a.op(8, x, reg(5), reg(10)) }},
		{"op8_in_false", "e(n) in o(n)", map[string]any{"5": map[string]any{"x": 1}},
			map[string]any{"R10": false}, func(a *asm) { a.op(8, abc, reg(5), reg(10)) }},
		{"op46_in2", "o(n) in o(n)", map[string]any{"5": "x", "6": map[string]any{"x": 1}},
			map[string]any{"R10": true}, func(a *asm) { a.op(46, reg(5), reg(6), reg(10)) }},
		{"op68_instanceof_true", "o(n) instanceof o(n)", map[string]any{"5": []any{}, "6": g("Array")},
			map[string]any{"R10": true}, func(a *asm) { a.op(68, reg(5), reg(6), reg(10)) }},
		{"op68_instanceof_false", "o(n) instanceof o(n)", map[string]any{"5": map[string]any{}, "6": g("Array")},
			map[string]any{"R10": false}, func(a *asm) { a.op(68, reg(5), reg(6), reg(10)) }},
		{"op45_delete", "delete v[i] returns true and removes only that key", map[string]any{"5": map[string]any{"x": 1, "y": 2}},
			map[string]any{"R10": true, "R5.x": undef, "R5.y": 2}, func(a *asm) { a.op(45, reg(5), x, reg(10)) }},
		{"op62_new_regexp", "new RegExp(pattern, flags)", nil,
			map[string]any{"s:R10": "/x/g"}, func(a *asm) { a.op(62, x, str{1, 0}, reg(10)) }},
		{"op11_new_array", "new Array(n) makes a sparse array of length n", nil,
			map[string]any{"R10.length": 3, "R10.0": undef}, func(a *asm) { a.op(11, lit(3), reg(10)) }},
		{"op16_typeof_function", "typeof on a callable", map[string]any{"5": g("Math.max")},
			map[string]any{"R10": "function"}, func(a *asm) { a.op(16, reg(5), reg(10)) }},
		{"op36_load_promise", "i[1][0] is the Promise captured by U", nil,
			map[string]any{"R10": g("Promise")}, func(a *asm) { a.op(36, reg(10)) }},
		{"op71_load_regenerator", "i[1][1] is W (regeneratorRuntime in p.js)", nil,
			map[string]any{"R10": map[string]any{"special": "W"}}, func(a *asm) { a.op(71, reg(10)) }},
		{"op39_window_get", "i[0][key] reads the global object O", nil,
			map[string]any{"R10": 77}, func(a *asm) { a.op(39, str{3, 3}, reg(10)) }},
		{"op10_scope_set_undefined", "op10 keeps the slot (no 'ball') but sets it to undefined", nil,
			map[string]any{"R10": undef}, func(a *asm) {
				a.op(19, lit(1), lit(42)).op(10, lit(1)).op(56, lit(1), reg(10))
			}},
		{"op74_jump", "unconditional jump to the tagged target", nil,
			map[string]any{"R10": undef, "notVisited": "skip"}, func(a *asm) {
				a.op(74, ref("end")).label("skip").op(52, lit(1), reg(10)).label("end")
			}},
		{"op83_jump_if_true_taken", "cond true reads the target and jumps", nil,
			map[string]any{"R10": 2}, func(a *asm) {
				a.op(83, lit(1), ref("t")).op(52, lit(1), reg(10)).op(72).label("t").op(52, lit(2), reg(10))
			}},
		{"op83_jump_if_true_not_taken", "cond false still consumes the target operand (else-branch read)", nil,
			map[string]any{"R10": 1}, func(a *asm) {
				a.op(83, lit(0), ref("t")).op(52, lit(1), reg(10)).op(72).label("t").op(52, lit(2), reg(10))
			}},
		{"op86_jump_if_false_taken", "cond false jumps", nil,
			map[string]any{"R10": 2}, func(a *asm) {
				a.op(86, lit(0), ref("t")).op(52, lit(1), reg(10)).op(72).label("t").op(52, lit(2), reg(10))
			}},
		{"op86_jump_if_false_not_taken", "cond true consumes the target and falls through", nil,
			map[string]any{"R10": 1}, func(a *asm) {
				a.op(86, lit(1), ref("t")).op(52, lit(1), reg(10)).op(72).label("t").op(52, lit(2), reg(10))
			}},
		{"vm_throw_crosses_native_boundary", "a VM closure called natively (op69) throws with no catch in its h() frame: the nested U rethrows to the native caller, the outer handler throws, and the outer U routes it to the VM catch", nil,
			map[string]any{"R10": 9, "pending": false}, func(a *asm) {
				a.op(opClosure, ref("f"), lit(0), lit(0), reg(8)).op(4, ref("c")).op(69, reg(8), reg(11)).op(72)
				a.label("c").op(70, reg(10)).op(80).op(72)
				a.label("f").op(85, lit(9))
			}},
		{"native_exception_caught_by_vm", "a native that throws (JSON.parse) is caught by the VM catch address with the original error object", map[string]any{"5": g("JSON.parse")},
			map[string]any{"R10.name": "SyntaxError", "pending": false}, func(a *asm) {
				a.op(4, ref("c")).op(66, reg(5), lb, reg(11)).op(72)
				a.label("c").op(70, reg(10)).op(80)
			}},
		{"vm_throw_through_native_callback", "Array.prototype.map calls a VM closure that throws; the error unwinds through map into the outer VM catch", map[string]any{"11": []any{5}},
			map[string]any{"R10": 9}, func(a *asm) {
				a.op(opClosure, ref("f"), lit(0), lit(1), reg(8)).op(0, reg(11), mapKey, reg(12))
				a.op(49, reg(9)).op(37, reg(9), lit(0), reg(8)).op(4, ref("c")).op(55, reg(11), reg(12), reg(9)).op(72)
				a.label("c").op(70, reg(10)).op(80).op(72)
				a.label("f").op(85, lit(9))
			}},
		{"native_callback_returns_value", "a VM closure as a map callback receives (element, index, array) in R4.. and its return value reaches the native", map[string]any{"11": []any{5}},
			map[string]any{"R10.0": 10, "R10.length": 1}, func(a *asm) {
				a.op(opClosure, ref("f"), lit(0), lit(1), reg(8)).op(0, reg(11), mapKey, reg(12))
				a.op(49, reg(9)).op(37, reg(9), lit(0), reg(8)).op(55, reg(11), reg(12), reg(9)).op(52, reg(2), reg(10)).op(72)
				a.label("f").op(33, reg(4), lit(2), reg(13)).op(65, reg(13))
			}},
		{"regenerator_generator_protocol", "Babel generator shape on the bundled regenerator-runtime: mark(g); g() returns an iterator; wrap calls the VM inner closure natively with the context; next() yields 5, then ctx.stop() completes", nil,
			map[string]any{"R14.value": 5, "R14.done": false, "R15.done": true, "R15.value": undef}, func(a *asm) {
				a.op(opClosure, ref("g"), lit(0), lit(0), reg(8)).op(71, reg(20)).op(0, reg(20), key("mark"), reg(21))
				a.op(49, reg(9)).op(37, reg(9), lit(0), reg(8)).op(55, reg(20), reg(21), reg(9))
				a.op(69, reg(8), reg(11)).op(0, reg(11), key("next"), reg(12)).op(49, reg(13))
				a.op(55, reg(11), reg(12), reg(13)).op(52, reg(2), reg(14)).op(55, reg(11), reg(12), reg(13)).op(52, reg(2), reg(15)).op(72)
				a.label("g").op(5, lit(50)).op(56, lit(50), reg(6)).op(71, reg(7)).op(0, reg(7), key("wrap"), reg(9))
				a.op(opClosure, ref("inner"), lit(0), lit(1), reg(10)).op(49, reg(11)).op(37, reg(11), lit(0), reg(10)).op(37, reg(11), lit(1), reg(6))
				a.op(55, reg(7), reg(9), reg(11)).op(65, reg(2))
				a.label("inner").op(0, reg(4), key("next"), reg(5)).op(84, reg(5), lit(0), reg(6)).op(86, reg(6), ref("second"))
				a.op(37, reg(4), key("next"), lit(2)).op(65, lit(5))
				a.label("second").op(0, reg(4), key("stop"), reg(7)).op(49, reg(8)).op(55, reg(4), reg(7), reg(8)).op(65, reg(2))
			}},
		{"promise_executor_is_vm_closure", "op36 loads Promise; op51 constructs it with a VM closure executor, which runs synchronously in a nested U and calls the native resolve", nil,
			map[string]any{"s:R10": "[object Promise]", "visited": "exec"}, func(a *asm) {
				a.op(36, reg(5)).op(opClosure, ref("exec"), lit(0), lit(2), reg(8)).op(49, reg(9)).op(37, reg(9), lit(0), reg(8))
				a.op(51, reg(5), reg(9), reg(10)).op(72)
				a.label("exec").op(66, reg(4), lit(5), reg(6)).op(67)
			}},
		{"dispatch_past_end_throws_into_vm", "u[undefined] returns the trap's identity array; calling it throws a TypeError that D routes to the VM catch address", nil,
			map[string]any{"R10.name": "TypeError", "pending": false}, func(a *asm) {
				a.op(4, ref("c")).op(74, lit(5000)).label("c").op(70, reg(10)).op(80)
			}},
	}
	out := make([]frameCase, 0, len(specs))
	for _, s := range specs {
		a := newAsm()
		a.op(opHalt).label("main")
		s.body(a)
		a.op(opHalt)
		words, err := a.build()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.name, err)
		}
		out = append(out, frameCase{Name: s.name, Words: words, Labels: a.labels, Init: s.init, Expect: s.expect, Note: s.note})
	}
	return out, nil
}
