package vm

import (
	"math"
	"os"
	"strings"
	"testing"
)

// TestPastedMethodologyClaims checks a third-party Kasada p.js methodology
// against this snapshot. Confirmed claims are asserted; refuted claims are
// asserted in their corrected form (see docs/REVERSE_ENGINEERING_WRITEUP.md).
func TestPastedMethodologyClaims(t *testing.T) {
	image := fixture(t)
	source, err := os.ReadFile("../source/p.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(source)

	// Phase 1: no "j-1.2." literal in the script text; "j-1." exists only in
	// the decoded string table.
	if strings.Contains(src, "j-1.") || !strings.Contains(image.Table, "j-1.") {
		t.Errorf("version marker location changed")
	}

	// Phase 2: decoder call, alphabet and base.
	call := `var t=A(H,"3lYDGQrK~tvHP<cUnS+5f9Nu|kyowRZ$Mq0p=AbLEz2eVdmgaCh46x7FTXBWsIJjOi81>^",39)`
	if !strings.Contains(src, call) || !strings.Contains(src, "function U(") {
		t.Errorf("decoder call or dispatch loop not found")
	}
	if m := encodedPattern.FindStringSubmatch(src); m == nil || len(m[1]) != 144123 {
		t.Errorf("encoded H length changed")
	}

	// Phase 3: p = f + ("" + true).length (L is still empty), m = t[f-1] ^ p
	// (L has 28 letters by then, so indexOf(".") = -1). The splice length is
	// t[m+1] + 2 = 6,277, not 86.
	if !strings.Contains(src, `var L="";var p=f+(L+true)[c];`) || !strings.Contains(src, `var m=t[f+L.indexOf(".")]^p;var K=t.splice(m,t[m+I.o[0]]+2);`) {
		t.Errorf("bootstrap expressions changed")
	}
	ex, err := ExtractScript(src)
	if err != nil {
		t.Fatal(err)
	}
	if ex.OriginalWords != 76487 || ex.BootstrapWord != 77132 || ex.StringOffset != 77132^(76487+4) || ex.RemovedWords != 6277 {
		t.Errorf("bootstrap values: %+v", ex)
	}
	if !strings.Contains(src, "S&4294967232|S*41&63") {
		t.Errorf("string cipher multiplier changed")
	}
	for _, s := range []string{"navigator", "fetch", "sha256", "createHash", "tp-v2-input", "workTime", "answers", "duration", "cryptoChallengeEnabled", "vxn", "/mfc", "x-kpsdk-v", "DataView", "setUint32"} {
		if !strings.Contains(image.Table, s) {
			t.Errorf("string table lacks %q", s)
		}
	}
	if strings.Contains(image.Table, "/tl") {
		t.Errorf("string table now contains /tl")
	}

	// Phase 4/5: arity is not count(e)+count(v)+count(B). v(n) reads no word,
	// o(n) reads one raw register word, B is the destination, and 83/86 read
	// two operands. Opcode roles corrected.
	h := image.Handlers
	if len(h) != 87 || len(h[83].Reads) != 2 || len(h[86].Reads) != 2 || len(h[5].Reads) != 1 {
		t.Errorf("handler arity: 83=%v 86=%v 5=%v", h[83].Reads, h[86].Reads, h[5].Reads)
	}
	for op, name := range map[int]string{74: "jump", 83: "cond_jump", 86: "cond_jump2", 85: "throw", 76: "bitand2", 28: "scope_chain_set", 56: "scope_chain_get"} {
		if h[op].Name != name {
			t.Errorf("op %d is %s, want %s", op, h[op].Name, name)
		}
	}

	// Phase 7: SHA-256 constants and 2^52 are decoded operands. Values below
	// 2^30 are tagged small integers, not [4, hi, lo] doubles.
	ins, err := image.Disassemble(0, image.CodeEnd)
	if err != nil {
		t.Fatal(err)
	}
	at := map[float64][]int{}
	for _, in := range ins {
		for _, op := range in.Operands {
			switch v := op.Value.(type) {
			case float64:
				at[v] = append(at[v], in.PC)
			case int64:
				at[float64(v)] = append(at[float64(v)], in.PC)
			}
		}
	}
	want := map[float64]int{math.Pow(2, 52): 9590, 0x6a09e667: 12007, 0xbb67ae85: 12017, 0x3c6ef372: 12027, 0x428a2f98: 13617}
	for v, pc := range want {
		found := false
		for _, p := range at[v] {
			found = found || p == pc
		}
		if !found {
			t.Errorf("constant %v: want operand at PC %d, got %v", v, pc, at[v])
		}
	}
	for _, v := range []float64{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5} {
		if len(at[v]) == 0 {
			t.Errorf("SHA-256 constant %#x not found as an operand", uint32(v))
		}
	}
}
