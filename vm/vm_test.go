package vm

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
	"unicode/utf16"
)

func fixture(t *testing.T) *Image {
	t.Helper()
	image, err := Load("../source")
	if err != nil {
		t.Fatal(err)
	}
	return image
}

func TestCorpusExtractionAndBoundaries(t *testing.T) {
	image := fixture(t)
	source, err := os.ReadFile("../source/p.js")
	if err != nil {
		t.Fatal(err)
	}
	ex, err := ExtractScript(string(source))
	if err != nil {
		t.Fatal(err)
	}
	if ex.OriginalWords != 76487 || ex.StringOffset != 1927 || ex.RemovedWords != 6277 || len(image.Units) != 6275 {
		t.Fatalf("unexpected bootstrap: %+v", ex)
	}
	r, err := NewPipeline(image).Analyze(context.Background(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Instructions) != 19578 || len(r.Entries) != 448 || r.CodeEnd != 70209 || len(r.TrailingData) != 1 || r.TrailingData[0] != 77132 {
		t.Fatalf("unexpected coverage: instructions=%d entries=%d code_end=%d data=%v", len(r.Instructions), len(r.Entries), r.CodeEnd, r.TrailingData)
	}
	boundaries := map[int]bool{}
	pc := 0
	for _, in := range r.Instructions {
		if in.PC != pc || in.End <= in.PC {
			t.Fatalf("lost alignment at %+v", in)
		}
		boundaries[pc] = true
		pc = in.End
	}
	if pc != r.CodeEnd {
		t.Fatalf("decoded to %d", pc)
	}
	for _, edge := range r.Edges {
		if !boundaries[edge.To] {
			t.Errorf("target not on boundary: %+v", edge)
		}
	}
	if len(r.Limitations) != 5 {
		t.Fatalf("unexpected unresolved targets: %v", r.Limitations)
	}
	if _, err := json.Marshal(r); err != nil {
		t.Fatal(err)
	}
}

func TestDecoderRegressionCases(t *testing.T) {
	base := fixture(t)
	cases := []struct {
		name  string
		words []int64
		end   int
		want  []string
		dest  int64
	}{
		{"value_before_register", []int64{3, 9, 128, 160}, 4, []string{"4", "R4"}, 5},
		{"register_word_is_not_tag", []int64{2, 4, 9, 160}, 4, []string{"R0", "4"}, 5},
		{"conditional", []int64{83, 16, 15}, 3, []string{"false", "7"}, -1},
		{"inverse_conditional", []int64{86, 20, 15}, 3, []string{"true", "7"}, -1},
		{"call_without_destination", []int64{55, 26, 192, 224}, 4, []string{"undefined", "R6", "R7"}, -1},
		{"scope_read", []int64{56, 3, 160}, 3, []string{"1"}, 5},
		{"signed_immediate", []int64{52, -1, 128}, 3, []string{"-1"}, 4},
		{"unsigned_word_signed_shift", []int64{52, 4294967295, 128}, 3, []string{"-1"}, 4},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			image := base.WithProgram(Program{Ints: c.words})
			in, err := image.Decode(0)
			if err != nil {
				t.Fatal(err)
			}
			if in.End != c.end || len(in.Operands) != len(c.want) {
				t.Fatalf("wrong consumption: %+v", in)
			}
			for j, w := range c.want {
				if in.Operands[j].Text != w {
					t.Errorf("operand %d=%s want %s", j, in.Operands[j].Text, w)
				}
			}
			if c.dest < 0 {
				if in.Dest != nil {
					t.Errorf("unexpected destination")
				}
			} else if in.Dest == nil || *in.Dest != c.dest {
				t.Errorf("destination=%v", in.Dest)
			}
		})
	}
}

func TestNumbersAndUTF16(t *testing.T) {
	base := fixture(t)
	for _, v := range []float64{math.SmallestNonzeroFloat64, math.Copysign(0, -1), -123.5, math.Inf(1), math.NaN()} {
		bits := math.Float64bits(v)
		image := base.WithProgram(Program{Ints: []int64{52, 4, int64(uint32(bits >> 32)), int64(uint32(bits)), 128}})
		in, err := image.Decode(0)
		if err != nil {
			t.Fatal(err)
		}
		if math.IsNaN(v) || math.IsInf(v, 0) {
			if _, err = json.Marshal(in); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if math.Float64bits(in.Operands[0].Value.(float64)) != bits {
			t.Errorf("float mismatch for %v", v)
		}
	}
	table := "a😀z"
	image := base.WithProgram(Program{Ints: []int64{52, 30, 2, 1, 128}, StringTable: &table})
	in, err := image.Decode(0)
	if err != nil {
		t.Fatal(err)
	}
	if in.Operands[0].Value != "😀" || len(image.Units) != len(utf16.Encode([]rune(table))) {
		t.Fatalf("UTF-16 offsets lost: %+v", in)
	}
}

func TestRejectMalformedPrograms(t *testing.T) {
	base := fixture(t)
	for _, words := range [][]int64{{-1}, {87}, {52}, {52, 4, 0}, {52, 30, -1, 0, 128}, {52, 30, 1, 100000, 128}, {52, 9}} {
		image := base.WithProgram(Program{Ints: words})
		if _, err := image.Decode(0); err == nil {
			t.Errorf("accepted malformed program %v", words)
		}
	}
	image := base.WithProgram(Program{Ints: []int64{52, 9, 128, 72}})
	if _, err := image.Disassemble(1, 4); err == nil {
		t.Error("accepted start inside an operand")
	}
	if _, err := image.Disassemble(0, 2); err == nil {
		t.Error("accepted end inside an instruction")
	}
	for _, raw := range []string{`null`, `[]`, `{}`, `[4294967296]`, `[1.5]`, `{"ints":[72],"P_Q":"a","string_table":"b"}`} {
		if _, err := ParseProgram([]byte(raw)); err == nil {
			t.Errorf("accepted invalid JSON program %s", raw)
		}
	}
	if _, err := ExtractScript(`var H="unterminated`); err == nil {
		t.Error("accepted unsupported source")
	}
	if _, err := BuildHandlers("u=new Proxy([function(){return null}])", nil); err == nil {
		t.Error("accepted wrong dispatch version")
	}
}

func TestLiteralFoldingPreservesMutableOperands(t *testing.T) {
	base := fixture(t)
	image := base.WithProgram(Program{Ints: []int64{43, 9, 7, 128}})
	in, err := image.Decode(0)
	if err != nil {
		t.Fatal(err)
	}
	if in.Simplified != "R4 = 7" || in.Pseudo != "R4 = (4 + 3)" {
		t.Fatalf("lost original or simplified expression: %+v", in)
	}
	image = base.WithProgram(Program{Ints: []int64{43, 128, 7, 160}})
	in, err = image.Decode(0)
	if err != nil {
		t.Fatal(err)
	}
	if in.Simplified != "" {
		t.Error("assumed a register constant")
	}
}

// Literal text must be valid, conventional JavaScript (the decompiler emits
// it): no Go exponent forms such as 1.116352408e+09, no "+Inf".
func TestLiteralTextUsesJavaScriptNumbers(t *testing.T) {
	base := fixture(t)
	for v, want := range map[float64]string{1116352408: "1116352408", math.Inf(1): "Infinity", math.Inf(-1): "-Infinity", math.Copysign(0, -1): "-0", 1e21: "1e+21"} {
		bits := math.Float64bits(v)
		in, err := base.WithProgram(Program{Ints: []int64{52, 4, int64(uint32(bits >> 32)), int64(uint32(bits)), 128}}).Decode(0)
		if err != nil {
			t.Fatal(err)
		}
		if in.Operands[0].Text != want {
			t.Errorf("operand %v rendered %q, want %q", v, in.Operands[0].Text, want)
		}
	}
}

// Folding reuses EvalPure, whose semantics passed the differential check
// against the original handlers through U for all 45 primitive opcodes.
func TestFoldingCoversEveryVerifiedPrimitiveHandler(t *testing.T) {
	base := fixture(t)
	table := "3"
	for _, c := range []struct {
		words []int64
		want  string
	}{
		{[]int64{2, 32 * 5, 1, 128}, ""},                                  // raw register read: never folded
		{[]int64{63, 11, 3, 128}, "R4 = 4"},                               // 5 - 1
		{[]int64{64, 30, 1, 0, 7, 128}, "R4 = true"},                      // "3" == 3
		{[]int64{43, 30, 1, 0, 7, 128}, `R4 = "33"`},                      // "3" + 3
		{[]int64{38, 3, 1, 128}, "R4 = 1"},                                // 1 | 0
		{[]int64{48, 26, 128}, "R4 = true"},                               // !undefined
		{[]int64{16, 40, 128}, `R4 = "object"`},                           // typeof null
		{[]int64{54, 30, 1, 0, 128}, "R4 = 3"},                            // +"3"
		{[]int64{35, 4, 0x41cdcd65, 0x00000000, 128}, "R4 = -1000000001"}, // ~1e9
	} {
		in, err := base.WithProgram(Program{Ints: c.words, StringTable: &table}).Decode(0)
		if err != nil {
			t.Fatal(err)
		}
		if in.Simplified != c.want {
			t.Errorf("%v: simplified %q, want %q (pseudo %q)", c.words, in.Simplified, c.want, in.Pseudo)
		}
	}
}

func TestSourceIntegrityAndExactReferences(t *testing.T) {
	base := fixture(t)
	r, err := NewPipeline(base).Analyze(context.Background(), Request{Query: "fetch"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.References) == 0 {
		t.Fatal("missing fetch references")
	}
	for _, ref := range r.References {
		if ref.Value != "fetch" {
			t.Errorf("non-exact query match: %+v", ref)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewPipeline(base).Analyze(ctx, Request{}); err == nil {
		t.Error("ignored canceled context")
	}
	source := `u=new Proxy([function(){var x="},function(){";function nested(){return {a:1}}},function(){return null}],{})`
	handlers, err := ExtractHandlers(source)
	if err != nil || len(handlers) != 2 || !strings.Contains(handlers[0], "nested") {
		t.Fatalf("nested handler extraction: %v %v", handlers, err)
	}
}
