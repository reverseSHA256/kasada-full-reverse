package vm

import (
	"math"
	"testing"
)

// Expected values below were observed by running the ORIGINAL handler bodies
// in Frida QJS (evidence/2026-10-15/frida/handler-edges.frida.json) and in
// Node v24.21.0 (V8). goja disagrees on ToInt32(1e21) and -0, so it is not
// the oracle here.

var negZero = math.Copysign(0, -1)

func num(f float64) Value { return Number(f) }

func TestEvalPureBinaryMatchesOriginalHandlers(t *testing.T) {
	cases := []struct {
		op   int
		a, b Value
		want Value
	}{
		{2, num(7), num(3), num(7.0 / 3)},  // o(n)/e(n)
		{60, num(3), num(7), num(3.0 / 7)}, // e(n)/o(n)
		{2, num(5), num(negZero), num(math.Inf(-1))},
		{25, num(negZero), num(1), num(negZero)}, // % keeps the dividend sign
		{25, num(-5), num(2), num(-1)},
		{50, num(1), num(0), num(math.NaN())},
		{22, num(-2147483649), num(0), num(negZero)},
		{9, num(1e21), num(1), num(-559939583)},
		{3, num(1e21), num(1), num(-559939583)},
		{32, num(1e21), num(1), num(0)},
		{47, num(1e21), num(1), num(1867513856)},
		{53, num(1e21), num(1), num(-1119879168)},
		{47, num(-1), num(33), num(2147483647)}, // shift count masked to 1
		{47, num(-8), num(1), num(2147483644)},
		{75, num(-1), num(33), num(-2)},
		{26, num(2147483648), num(1), num(-2147483647)},
		{27, String("3"), num(3), String("33")},
		{43, num(3), String("3"), String("33")},
		{41, num(1e21), num(1), num(1e21)},
		{27, Null(), Undefined(), num(math.NaN())},
		{27, Bool(true), num(1), num(2)},
		{58, num(5.5), String("x"), String("5.5x")},
		{58, num(1e21), String(""), String("1e+21")},
		{58, num(-1e-7), String(""), String("-1e-7")},
		{58, num(123456789012), String(""), String("123456789012")},
		{63, String("7"), String("30"), num(-23)},
		{21, String(" 12 "), num(0), num(12)},
		{21, String("0x1f"), num(0), num(31)},
		{21, String("abc"), num(0), num(math.NaN())},
		{21, String(""), num(0), num(0)},
		{12, String("7"), String("30"), Bool(false)}, // string comparison
		{12, num(7), String("30"), Bool(true)},
		{13, num(3), num(3), Bool(false)},
		{44, num(3), num(3), Bool(true)},
		{77, num(math.NaN()), num(math.NaN()), Bool(false)},
		{78, Null(), num(0), Bool(true)},
		{78, Undefined(), num(0), Bool(false)},
		{64, Null(), Undefined(), Bool(true)},
		{64, String("3"), num(3), Bool(true)},
		{79, Bool(true), num(1), Bool(true)},
		{79, Null(), num(0), Bool(false)},
		{7, String(""), num(0), Bool(false)},
		{30, String("3"), num(3), Bool(false)},
		{84, num(negZero), num(0), Bool(true)},
		{73, num(math.NaN()), num(math.NaN()), Bool(false)},
		{82, num(1), num(1), Bool(false)},
		{23, Null(), Undefined(), Bool(true)},
	}
	for _, c := range cases {
		got, ok := EvalPure(c.op, []Value{c.a, c.b})
		if !ok {
			t.Errorf("op%d(%v,%v): not evaluated", c.op, c.a, c.b)
			continue
		}
		if !SameValue(got, c.want) {
			t.Errorf("op%d(%v,%v) = %v, want %v", c.op, c.a, c.b, got, c.want)
		}
	}
}

func TestEvalPureUnaryMatchesOriginalHandlers(t *testing.T) {
	cases := []struct {
		op      int
		in, out Value
	}{
		{16, num(1), String("number")},
		{16, Null(), String("object")},
		{16, Undefined(), String("undefined")},
		{16, String(""), String("string")},
		{16, Bool(false), String("boolean")},
		{35, num(4294967295), num(0)},
		{35, num(2147483648), num(2147483647)},
		{35, String(" 12 "), num(-13)},
		{48, String(""), Bool(true)},
		{48, String("0"), Bool(false)},
		{48, num(negZero), Bool(true)},
		{48, num(math.NaN()), Bool(true)},
		{54, String("1e3"), num(1000)},
		{54, Null(), num(0)},
		{54, Undefined(), num(math.NaN())},
		{54, String("Infinity"), num(math.Inf(1))},
		{54, String("-0"), num(negZero)},
		{54, String("1_0"), num(math.NaN())},
		{54, String("inf"), num(math.NaN())},
	}
	for _, c := range cases {
		got, ok := EvalPure(c.op, []Value{c.in})
		if !ok || !SameValue(got, c.out) {
			t.Errorf("op%d(%v) = %v (%v), want %v", c.op, c.in, got, ok, c.out)
		}
	}
}

func TestEvalPureRejectsNonPrimitiveHandlers(t *testing.T) {
	for _, op := range []int{0, 6, 8, 11, 45, 55, 62, 66, 68} {
		if _, ok := EvalPure(op, []Value{num(1), num(2)}); ok {
			t.Errorf("op%d must not be folded: it touches objects or calls", op)
		}
	}
}

func TestFormatNumberUsesJavaScriptSpelling(t *testing.T) {
	for in, want := range map[float64]string{
		1116352408: "1116352408", 2147483649: "2147483649", 0.1: "0.1", 1e21: "1e+21",
		1e-7: "1e-7", 123e-20: "1.23e-18", 0.000001: "0.000001", -1.5: "-1.5",
		math.Inf(1): "Infinity", math.Inf(-1): "-Infinity", negZero: "0", 3.0 / 7: "0.42857142857142855",
	} {
		if got := FormatNumber(in); got != want {
			t.Errorf("FormatNumber(%v) = %q, want %q", in, got, want)
		}
	}
	if got := FormatNumber(math.NaN()); got != "NaN" {
		t.Errorf("NaN: %q", got)
	}
}
