package vm

import "testing"

// Operand tags are per build. Probed in the ORIGINAL readers:
// 522 g=[14,2,44,8,20,26] -> string, true, undefined, false, null, double;
// 904 g=[38,40,20,44,6,22] -> null, double, false, undefined, string, true.
// Note 20 is null in 522 but false in 904, so a kernel that assumes one build
// silently mis-decodes the other.
func TestLive904OperandTags(t *testing.T) {
	want522 := LiveOperandTags{String: 14, Double: 26, True: 2, False: 8, Null: 20, Undefined: 44}
	if got := Live522OperandTags(); got != want522 {
		t.Fatalf("522 tags %+v want %+v", got, want522)
	}
	want904 := LiveOperandTags{String: 6, Double: 40, True: 22, False: 20, Null: 38, Undefined: 44}
	if got := Live904OperandTags(); got != want904 {
		t.Fatalf("904 tags %+v want %+v", got, want904)
	}
}

// A kernel decoding with the 904 tags must read each operand kind and consume
// exactly the words the original U reader consumes: 1 word for null/true/false/
// undefined, 3 for a double and 3 for a string (tag + length + offset).
func TestLive904KernelOperandDecoding(t *testing.T) {
	table := UTF16Units("0123456789")
	// 6,2,3 -> string of length 2 at offset 3; 40,hi,lo -> 1.0; then the
	// single-word tags; then an odd word (encoded small integer) and a
	// register word.
	words := []int64{
		6, 2, 3,
		40, 0x3ff00000, 0,
		38, 22, 20, 44,
		(7 << 1) | 1,
		4 << 5,
	}
	events := []string{}
	dispatch := &control904Realm{mode: "normal", events: &events, values: map[string]LiveValue{}}
	kernel, err := NewLiveKernel(words, table, dispatch, LiveHandlerIO{}, [4]LiveValue{})
	if err != nil {
		t.Fatal(err)
	}
	kernel.Tags = Live904OperandTags()
	frame := &LiveControlFrame{PC: LivePrimitive(Number(0)), Scope: &LiveScope{}}
	if err = kernel.SetRegister(frame, 4, LivePrimitive(String("R4"))); err != nil {
		t.Fatal(err)
	}
	frame.PC = LivePrimitive(Number(0))
	state := &LiveControlState{Frame: frame}
	type expectation struct {
		text  string
		endPC float64
	}
	for _, want := range []expectation{
		{`"34"`, 3},
		{"1", 6},
		{"null", 7},
		{"true", 8},
		{"false", 9},
		{"undefined", 10},
		{"7", 11},
		{`"R4"`, 12},
	} {
		value, err := kernel.read(state, "value")
		if err != nil {
			t.Fatalf("read before PC %v: %v", want.endPC, err)
		}
		got := "undefined"
		switch {
		case value.Primitive.Kind == KindString:
			got = `"` + value.Primitive.Str + `"`
		case value.Primitive.Kind != KindUndefined:
			got = value.Primitive.Source()
		}
		if got != want.text {
			t.Fatalf("decoded %s, want %s", got, want.text)
		}
		if frame.PC.Primitive.Num != want.endPC {
			t.Fatalf("after %s PC is %v, want %v", want.text, frame.PC.Primitive.Num, want.endPC)
		}
	}
}
