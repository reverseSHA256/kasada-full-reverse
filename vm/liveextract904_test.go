package vm

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"
)

// The 904 live source and its Node oracle dump are private evidence, not
// committed fixtures. When present, compare every decoded word, string unit
// and handler source against the ORIGINAL prelude run under Node.
func TestLive904ExtractionAgainstOriginal(t *testing.T) {
	source, err := os.ReadFile("../evidence/2026-10-19/src904/ips-904.js")
	if os.IsNotExist(err) {
		t.Skip("private 904 live fixture unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../evidence/2026-10-19/ips904/oracle-904.json")
	if err != nil {
		t.Fatal(err)
	}
	var oracle struct {
		At           int64           `json:"at"`
		DelayedKey   int             `json:"delayedKey"`
		Bucket       int64           `json:"bucket"`
		ProgramWords int             `json:"programWords"`
		TableUnits   int             `json:"tableUnits"`
		PreSpliceLen int             `json:"preSpliceLen"`
		StringOffset int             `json:"stringOffset"`
		RecordTag    int64           `json:"recordTag"`
		RecordLen    int             `json:"recordLen"`
		Program      []int64         `json:"program"`
		Table        json.RawMessage `json:"table"`
		Handlers     []struct {
			Opcode int    `json:"opcode"`
			Source string `json:"source"`
		} `json:"handlers"`
	}
	if err = json.Unmarshal(b, &oracle); err != nil {
		t.Fatal(err)
	}
	at := time.UnixMilli(oracle.At)
	r, err := ExtractLive904Script(string(source), at, uint16(oracle.DelayedKey))
	if err != nil {
		t.Fatal(err)
	}
	if r.Bucket != oracle.Bucket {
		t.Fatalf("bucket %d want %d", r.Bucket, oracle.Bucket)
	}
	if r.OriginalWords != oracle.PreSpliceLen {
		t.Fatalf("pre-splice words %d want %d", r.OriginalWords, oracle.PreSpliceLen)
	}
	if r.StringOffset != oracle.StringOffset {
		t.Fatalf("string offset %d want %d", r.StringOffset, oracle.StringOffset)
	}
	if !reflect.DeepEqual(r.Program.Ints, oracle.Program) {
		t.Fatalf("decoded words differ from original (%d vs %d)", len(r.Program.Ints), len(oracle.Program))
	}
	table, err := parseUTF16JSON(oracle.Table)
	if err != nil {
		t.Fatal(err)
	}
	if *r.Program.StringTable != table {
		t.Fatal("decoded string units differ from original")
	}
	if len(r.Handlers) != len(oracle.Handlers) {
		t.Fatalf("handler count %d want %d", len(r.Handlers), len(oracle.Handlers))
	}
	for _, h := range oracle.Handlers {
		if r.Handlers[h.Opcode] != h.Source {
			t.Fatalf("handler %d differs from the original Proxy output:\n go: %s\n js: %s", h.Opcode, r.Handlers[h.Opcode], h.Source)
		}
	}
	if _, err = ExtractLive904Script(string(source), time.UnixMilli(0), uint16(oracle.DelayedKey)); err == nil {
		t.Fatal("incorrect time bucket bypassed the 19-word checksum")
	}
	if _, err = ExtractLive904Script(string(source), at, uint16(oracle.DelayedKey)+1); err == nil {
		t.Fatal("wrong delayed handler key produced an accepted extraction")
	}
	// The 522 profile must reject this source rather than silently mis-decode.
	if _, err = ExtractLiveScript(string(source), at, 147); err == nil {
		t.Fatal("522 profile accepted a 904 source")
	}
}
