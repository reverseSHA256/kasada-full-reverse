package vm

import "testing"

func TestLivePrimitiveObservedOperations(t *testing.T) {
	for _, c := range []struct {
		source string
		args   []Value
		want   Value
	}{
		{"function(n,e,a,v,i,o){var r=o[5];a(n,r(n)>>r(n))}", []Value{Number(-4294967297), Number(33)}, Number(-1)},
		{"function(n,e,a,v,i,o){var r=o[5];a(n,r(n)>>>e(n))}", []Value{Number(-1), Number(-1)}, Number(1)},
		{"function(n,e,a,v,i,o){a(n,e(n)+e(n))}", []Value{Undefined(), String("9")}, String("undefined9")},
		{"function(n,e,a,v,i,o){a(n,typeof e(n))}", []Value{Null()}, String("object")},
		{"function(n,e,a,v,i,o){var v=e(n),i=e(n);a(n,v<i)}", []Value{String("😀"), String("\ue000")}, Bool(true)},
		{"function(n,e,a,v,i,o){a(n,(e(n)|e(n))+(e(n)&e(n)))}", []Value{Number(-1), Number(0), Number(2), Number(3)}, Number(1)},
		{"function(n,e,a,v,i,o){a(n,(e(n)^e(n))+((e(n)&e(n))<<2))}", []Value{Number(7), Number(3), Number(6), Number(2)}, Number(12)},
		{"function(n,e,a,v,i,o){var r=o[5];a(n,e(n)-r(n))}", []Value{String("9"), Number(-7)}, Number(16)},
		{"function(n,e,a,v,i,o){a(n,e(n)-e(n))}", []Value{String("9"), Number(-7)}, Number(16)},
		{"function(n,e,a,v,i,o){var r=o[5];a(n,r(n)-r(n))}", []Value{String("9"), Number(-7)}, Number(16)},
		{"function(n,e,a,v,i,o){var r=o[5];a(n,r(n)-e(n))}", []Value{String("9"), Number(-7)}, Number(16)},
		{"function(n,e,a,v,i,o){var v=\"safeEval\";a(n,v+e(n)+e(n)+e(n))}", []Value{String("9"), Number(-7), Bool(false)}, String("safeEval9-7false")},
		{"function(n,e,a,v,i,o){var v=\"Function('return process')()\";a(n,v+e(n)+e(n)+e(n))}", []Value{String("9"), Number(-7), Bool(false)}, String("Function('return process')()9-7false")},
		{"function(n,e,a,v,i,o){var v=\"execSync\";a(n,v+e(n)+e(n)+e(n))}", []Value{String("9"), Number(-7), Bool(false)}, String("execSync9-7false")},
		{"function(n,e,a,v,i,o){var v=\"window.localState\";a(n,v+e(n)+e(n)+e(n))}", []Value{String("9"), Number(-7), Bool(false)}, String("window.localState9-7false")},
	} {
		p, ok := CompileLivePrimitive(c.source)
		if !ok {
			t.Fatalf("original primitive unsupported: %s", c.source)
		}
		got, err := p.Evaluate(c.args)
		if err != nil || !SameValue(got, c.want) {
			t.Fatalf("%s: %s %v, expected observed %s", p.Operator, got, err, c.want)
		}
		if _, err = p.Evaluate(nil); err == nil {
			t.Fatal("accepted missing operands")
		}
	}
	for _, s := range []string{"function(n,e,a,v,i,o){a(n,e(n)[e(n)])}", "function(n,e,a,v,i,o){a(n,r(n)+r(n))}", "function(n,e,a,v,i,o){a(n,e(n)&&e(n))}"} {
		if _, ok := CompileLivePrimitive(s); ok {
			t.Fatalf("accepted unestablished source: %s", s)
		}
	}
	if _, err := (LivePrimitivePlan{Operator: "unknown", Reads: []string{"value", "value"}}).Evaluate([]Value{Number(1), Number(2)}); err == nil {
		t.Fatal("accepted invalid plan")
	}
}
