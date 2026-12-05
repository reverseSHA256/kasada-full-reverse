package vm

import (
	"fmt"
	"strings"
	"testing"
)

func TestRecoverFunctionsPartitionsCorpus(t *testing.T) {
	image := fixture(t)
	ins, err := image.Disassemble(0, image.CodeEnd)
	if err != nil {
		t.Fatal(err)
	}
	fns := RecoverFunctions(ins)
	if len(fns) != 449 {
		t.Fatalf("functions = %d, want 448 closures + bootstrap", len(fns))
	}
	owner := map[int]int{}
	for _, f := range fns {
		if len(f.Unresolved) != 0 {
			t.Errorf("f%d has dynamic targets %v", f.Entry, f.Unresolved)
		}
		if f.Entry != BootstrapEntry && f.Parent == nil {
			t.Errorf("f%d has no defining function", f.Entry)
		}
		for _, pc := range f.Instructions {
			if prev, ok := owner[pc]; ok {
				t.Fatalf("pc %d owned by f%d and f%d", pc, prev, f.Entry)
			}
			owner[pc] = f.Entry
		}
	}
	if len(ins)-len(owner) > 40 {
		t.Fatalf("%d of %d instructions unreachable from any entry", len(ins)-len(owner), len(ins))
	}
}

func TestDecompileKeepsEveryLivePC(t *testing.T) {
	image := fixture(t)
	ins, err := image.Disassemble(0, image.CodeEnd)
	if err != nil {
		t.Fatal(err)
	}
	out := Decompile(ins, RecoverFunctions(ins))
	for _, want := range []string{
		"R6 = R5.from;",          // Preserve getter before argument setup.
		"R2 = R6.apply(R5, R7);", // Preserve argument array setters/constructor.
		"(typeof window.Symbol)", // member sugar + inlining
		"catch_handler = L411; // try {",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("decompiled output lacks %q", want)
		}
	}
	for _, in := range ins {
		if !strings.Contains(out, fmt.Sprintf("// %d ", in.PC)) {
			t.Errorf("decompiler lost source PC %d", in.PC)
		}
	}
}

func TestScopeBindingRequiresAllPredecessors(t *testing.T) {
	// Only the fall-through path declares slot 1. At the join, lookup must
	// remain dynamic, rather than assuming a declaration on the other path.
	img := fixture(t).WithProgram(Program{Ints: []int64{72, 83, 128, 19, 19, 3, 15, 74, 21, 80, 56, 3, 160, 72}})
	ins, err := img.Disassemble(0, 14)
	if err != nil {
		t.Fatal(err)
	}
	out := Decompile(ins, RecoverFunctions(ins))
	if !strings.Contains(out, "R5 = scope_chain.get(1);") {
		t.Fatalf("assumed a path-dependent local slot:\n%s", out)
	}
}

func TestInlineRespectsLiveness(t *testing.T) {
	// R4 = 1+2 is read twice, so it must not be inlined into either reader.
	img := fixture(t).WithProgram(Program{Ints: []int64{72, 43, 3, 5, 128, 52, 128, 160, 65, 128, 72}})
	ins, err := img.Disassemble(0, 11)
	if err != nil {
		t.Fatal(err)
	}
	out := Decompile(ins, RecoverFunctions(ins))
	if !strings.Contains(out, "R4 = 3;") || !strings.Contains(out, "return R4;") {
		t.Fatalf("unexpected lift:\n%s", out)
	}
}

func TestFunctionEntryForReplacementProgram(t *testing.T) {
	img := fixture(t).WithProgram(Program{Ints: []int64{43, 3, 5, 128, 72}})
	ins, err := img.Disassemble(0, 5)
	if err != nil {
		t.Fatal(err)
	}
	fns := RecoverFunctions(ins)
	if len(fns) != 1 || fns[0].Entry != 0 || len(fns[0].Instructions) != 2 {
		t.Fatalf("replacement entry was not recovered: %+v", fns)
	}
	if fns := RecoverFunctions(nil); len(fns) != 0 {
		t.Fatalf("empty input created functions: %+v", fns)
	}
}
