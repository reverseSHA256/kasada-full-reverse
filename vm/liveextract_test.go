package vm

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"
)

// The live source is private evidence, deliberately not a committed fixture.
// When present, compare every decoded word, string unit and handler source.
func TestLiveExtractionAgainstOriginal(t *testing.T) {
	source, err := os.ReadFile("../evidence/2026-10-15/deep/ips-live.js")
	if os.IsNotExist(err) {
		t.Skip("private live fixture unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../evidence/2026-10-15/deep/ips-reader-probes-v3/original-unwrap.json")
	if err != nil {
		t.Fatal(err)
	}
	var oracle struct {
		Program  []int64
		Table    map[string]json.RawMessage
		Handlers []struct {
			Opcode int
			Source string
		}
	}
	if err = json.Unmarshal(b, &oracle); err != nil {
		t.Fatal(err)
	}
	r, err := ExtractLiveScript(string(source), time.Date(2026, 10, 15, 17, 45, 0, 0, time.UTC), 147)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.Program.Ints, oracle.Program) {
		t.Fatal("decoded words differ from original")
	}
	table, err := parseUTF16JSON(oracle.Table["b"])
	if err != nil {
		t.Fatal(err)
	}
	if *r.Program.StringTable != table {
		t.Fatal("decoded string units differ from original")
	}
	if len(r.Handlers) != len(oracle.Handlers) {
		t.Fatal("handler count mismatch")
	}
	for _, h := range oracle.Handlers {
		if r.Handlers[h.Opcode] != h.Source {
			t.Fatalf("handler %d differs from original Proxy output", h.Opcode)
		}
	}
	if _, err = ExtractLiveScript(string(source), time.UnixMilli(0), 147); err == nil {
		t.Fatal("incorrect time bucket bypassed checksum")
	}
	if _, err = ExtractLiveScript(string(source), time.Date(2026, 10, 15, 17, 45, 0, 0, time.UTC), 148); err == nil {
		t.Fatal("wrong delayed handler key produced an accepted extraction")
	}
}

func TestLiveOperandTagsAndProfileIdentity(t *testing.T) {
	table := "😀"
	body := "controlled operand layout"
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	ex := &LiveExtraction{Program: Program{Ints: []int64{0, -3, 14, 2, 0, 26, 0x3ff00000, 0, 2, 8, 20, 44, 128, 192, 12345}, StringTable: &table}, Handlers: []string{body}}
	p := LiveReadProfile{Handlers: []LiveHandlerReads{{SHA256: hash, Reads: []string{"value", "value", "value", "value", "value", "value", "value", "register", "destination"}}}}
	ins, err := DisassembleLive(ex, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(ins) != 1 || ins[0].End != 14 {
		t.Fatalf("wrong boundaries: %v", ins)
	}
	want := []string{"-2", `"😀"`, "1", "true", "false", "null", "undefined", "R4", "R6"}
	for i, r := range ins[0].Reads {
		if r.Operand.Text != want[i] {
			t.Fatalf("read %d=%s want %s", i, r.Operand.Text, want[i])
		}
	}
	p.Handlers[0].SHA256 = "wrong"
	if _, err = DisassembleLive(ex, p); err == nil {
		t.Fatal("accepted unrelated handler profile")
	}
}

func TestLiveProfileRejectsMalformedEffects(t *testing.T) {
	table := ""
	body := "controlled property access"
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	ex := &LiveExtraction{Program: Program{Ints: []int64{0, 3, 5, 128, 12345}, StringTable: &table}, Handlers: []string{body}}
	p := LiveReadProfile{Handlers: []LiveHandlerReads{{SHA256: hash, Reads: []string{"value", "value", "destination"}, Effects: []LiveHandlerEffect{{Kind: "property_get", ReadCount: 2}}}}}
	if _, err := VerifyLiveTrace(ex, p, nil); err != nil {
		t.Fatal(err)
	}
	for _, effect := range []LiveHandlerEffect{{Kind: "property_get", ReadCount: -1}, {Kind: "property_get", ReadCount: 3}, {Kind: "property_set", ReadCount: 2}, {Kind: "property_set", ReadCount: 9}, {Kind: "unknown", ReadCount: 2}} {
		p.Handlers[0].Effects = []LiveHandlerEffect{effect}
		if _, err := VerifyLiveTrace(ex, p, nil); err == nil {
			t.Fatalf("accepted malformed observation: %+v", effect)
		}
	}
	p.Handlers[0].Effects = nil
	p.Handlers[0].Reads = []string{"unknown"}
	if _, err := VerifyLiveTrace(ex, p, nil); err == nil {
		t.Fatal("accepted unknown reader")
	}
}
