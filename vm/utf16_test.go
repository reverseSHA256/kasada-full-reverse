package vm

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Original g() and P.g() were evaluated in Node on 2026-10-15. For the
// table "a😀z", tag-30 slices (length=1, offset=1/2) retain d83d/de00;
// JSON.stringify emits "\ud83d" / "\ude00". Evidence is recorded under
// evidence/2026-10-15/executor/utf16-original-node.json.
func TestDecodePreservesIsolatedSurrogates(t *testing.T) {
	base := fixture(t)
	table := "a😀z"
	for _, c := range []struct {
		offset int64
		unit   uint16
		source string
	}{
		{1, 0xd83d, `"\ud83d"`},
		{2, 0xde00, `"\ude00"`},
	} {
		image := base.WithProgram(Program{Ints: []int64{52, 30, 1, c.offset, 128}, StringTable: &table})
		in, err := image.Decode(0)
		if err != nil {
			t.Fatal(err)
		}
		op := in.Operands[0]
		if units := UTF16Units(op.Value.(string)); !reflect.DeepEqual(units, []uint16{c.unit}) || op.Text != c.source {
			t.Fatalf("offset %d: units=%x text=%s", c.offset, units, op.Text)
		}
		data, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), `"value":`+c.source) {
			t.Fatalf("operand JSON replaced surrogate: %s", data)
		}
		var back Instruction
		if err := json.Unmarshal(data, &back); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(UTF16Units(back.Operands[0].Value.(string)), []uint16{c.unit}) {
			t.Fatalf("operand JSON round trip lost %x", c.unit)
		}
	}
}

func TestUTF16ValuesRetainCodeUnits(t *testing.T) {
	high, low := String(UTF16String([]uint16{0xd83d})), String(UTF16String([]uint16{0xde00}))
	joined, ok := EvalPure(43, []Value{high, low})
	if !ok || !SameValue(joined, String("😀")) {
		t.Fatalf("concatenated surrogate halves differ from scalar pair: %s", joined.Source())
	}
	for _, c := range []struct {
		a, b Value
		want bool
	}{
		{high, String("\ufffd"), true},
		{low, String("\ufffd"), true},
		{high, low, true},
	} {
		got, ok := EvalPure(12, []Value{c.a, c.b})
		if !ok || !SameValue(got, Bool(c.want)) {
			t.Fatalf("UTF-16 comparison %s < %s = %s", c.a.Source(), c.b.Source(), got.Source())
		}
	}
	if SameValue(high, String("\ufffd")) {
		t.Fatal("isolated surrogate aliases replacement character")
	}
}

func TestUTF16JSONRoundTrip(t *testing.T) {
	units := []uint16{0, '"', '\\', '\n', 0xd800, 'x', 0xdc00, 0xd83d, 0xde00, 0x2028, 0xfffd}
	s := UTF16String(units)
	if got := UTF16Units(s); !reflect.DeepEqual(got, units) {
		t.Fatalf("WTF-8 round trip: %x != %x", got, units)
	}
	for _, field := range []string{"string_table", "P_Q"} {
		input := `{"ints":[72],"` + field + `":` + quoteUTF16(s) + `}`
		p, err := ParseProgram([]byte(input))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(UTF16Units(*p.StringTable), units) {
			t.Fatalf("%s input replaced code units", field)
		}
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseProgram(data)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(UTF16Units(*back.StringTable), units) {
			t.Fatalf("%s output replaced code units: %s", field, data)
		}
	}
	v := String(s)
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var back Value
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if !SameValue(v, back) || !strings.Contains(string(data), `\ud800`) {
		t.Fatalf("Value JSON lost code units: %s", data)
	}
}
