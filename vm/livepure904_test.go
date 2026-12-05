package vm

import "testing"

// Build 904 slot 171 is a(n, e(n)>>e(n) ^ e(n)<<e(n)): a four-operand compound
// primitive in the same family as the 522 "or-plus-and" and
// "xor-plus-shifted-and" superinstructions. JavaScript binds >> and << tighter
// than ^, so the value is (a>>b) ^ (c<<d) with ToInt32 shift semantics and the
// shift count masked to 5 bits.
func TestLive904ShiftXorShiftPrimitive(t *testing.T) {
	const source = "function(n,e,a,v,i,o){a(n,e(n)>>e(n)^e(n)<<e(n))}"
	p, ok := CompileLivePrimitive(source)
	if !ok {
		t.Fatal("904 slot 171 did not compile as a primitive")
	}
	if got := len(p.Reads); got != 4 {
		t.Fatalf("reads %d want 4", got)
	}
	for i, kind := range p.Reads {
		if kind != "value" {
			t.Fatalf("read %d is %q, want value", i, kind)
		}
	}
	cases := []struct {
		a, b, c, d float64
		want       float64
	}{
		{1024, 3, 1, 4, 128 ^ 16},
		{-1, 1, 1, 0, -1 ^ 1},
		{-8, 2, -1, 31, -2 ^ -2147483648},
		{7, 0, 0, 0, 7},
		{2147483647, 16, 255, 24, 32767 ^ -16777216},
		// Shift counts are taken modulo 32, and operands go through ToInt32.
		{1, 32, 1, 33, 1 ^ 2},
		{4.9, 1, 2.9, 1, 2 ^ 4},
	}
	for _, c := range cases {
		got, err := p.Evaluate([]Value{Number(c.a), Number(c.b), Number(c.c), Number(c.d)})
		if err != nil {
			t.Fatalf("(%v>>%v)^(%v<<%v): %v", c.a, c.b, c.c, c.d, err)
		}
		if got.Kind != KindNumber || got.Num != c.want {
			t.Fatalf("(%v>>%v)^(%v<<%v) = %v, want %v", c.a, c.b, c.c, c.d, got.Source(), c.want)
		}
		// Evaluate alone once hid a missing Execute branch. Exercise the same
		// source through the actual handler path as well.
		operands := []Value{Number(c.a), Number(c.b), Number(c.c), Number(c.d)}
		consumed, stores := 0, 0
		var stored LiveValue
		err = p.Execute(LiveHandlerIO{
			Read: func(kind string) (LiveValue, error) {
				if kind != "value" || consumed >= len(operands) {
					t.Fatal("unexpected shift/xor operand reader")
				}
				value := LivePrimitive(operands[consumed])
				consumed++
				return value, nil
			},
			Store: func(value LiveValue) error { stores++; stored = value; return nil },
		})
		if err != nil || consumed != 4 || stores != 1 || stored.Primitive.Kind != KindNumber || stored.Primitive.Num != c.want {
			t.Fatalf("shift/xor Execute: consumed=%d stores=%d value=%v err=%v", consumed, stores, stored, err)
		}
	}
	// Non-numeric operands must coerce exactly as the original does.
	got, err := p.Evaluate([]Value{String("1024"), String("3"), Undefined(), Bool(true)})
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != KindNumber || got.Num != 128 {
		t.Fatalf("coerced result %v, want 128", got.Source())
	}
}
