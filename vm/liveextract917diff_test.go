package vm

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"
)

// Differential gate for build j-1.2.917 against the ORIGINAL decoder.
//
// evidence/2026-10-20/oracle917/oracle-917.json is produced by running the
// shipped 917 prelude under Node at a pinned clock with a logging probe
// (dump-ips-oracle.js), reading the program words, the string table, the
// spliced record and every handler source out of the REAL Proxy pool. This
// test requires pure Go to reproduce all of it exactly.
//
// Unlike the profile tests, this one is a characterization check written after
// the implementation: it compares against oracle data captured once the port
// already worked. It cannot have driven the implementation, and it is kept
// because it is the only thing that would catch a silent decoder regression on
// this build.

type live917Oracle struct {
	At           int64   `json:"at"`
	DelayedKey   int     `json:"delayedKey"`
	Factor       int64   `json:"factor"`
	Bucket       int64   `json:"bucket"`
	ProgramWords int     `json:"programWords"`
	TableUnits   int     `json:"tableUnits"`
	PreSpliceLen int     `json:"preSpliceLen"`
	StringOffset int     `json:"stringOffset"`
	H            int     `json:"H"`
	G            []int64 `json:"g"`
	RecordTag    int64   `json:"recordTag"`
	RecordLen    int     `json:"recordLen"`
	Handlers     []struct {
		Opcode int    `json:"opcode"`
		Source string `json:"source"`
	} `json:"handlers"`
	Program []int64         `json:"program"`
	Table   json.RawMessage `json:"table"`
}

func load917Oracle(t *testing.T) live917Oracle {
	t.Helper()
	b, err := os.ReadFile("../evidence/2026-10-20/oracle917/oracle-917.json")
	if os.IsNotExist(err) {
		t.Skip("private 917 oracle unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	var o live917Oracle
	if err = json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestLive917ExtractionMatchesTheOriginalDecoder(t *testing.T) {
	oracle := load917Oracle(t)
	source := read917Source(t)
	profile := Live917Profile()

	// The oracle's own g array must be the one the profile declares, or the
	// tag table below is describing a different build.
	if !reflect.DeepEqual(oracle.G, []int64{6, 48, 40, 46, 44, 4}) {
		t.Fatalf("oracle g = %v, not the 917 array", oracle.G)
	}
	if oracle.RecordTag != profile.Tags.String {
		t.Fatalf("oracle record tag %d, profile string tag %d", oracle.RecordTag, profile.Tags.String)
	}
	if oracle.Factor != profile.BucketFactor {
		t.Fatalf("oracle bucket factor %d, profile %d", oracle.Factor, profile.BucketFactor)
	}

	r, err := ExtractLiveProfileScript(source, time.UnixMilli(oracle.At),
		uint16(oracle.DelayedKey), profile)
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
	// H = c + ("" + true).length, the offset the original xors the last word with.
	if oracle.H != oracle.PreSpliceLen+4 {
		t.Fatalf("oracle H %d is not preSpliceLen+4 (%d)", oracle.H, oracle.PreSpliceLen+4)
	}
	if len(r.Program.Ints) != oracle.ProgramWords {
		t.Fatalf("program words %d want %d", len(r.Program.Ints), oracle.ProgramWords)
	}
	if !reflect.DeepEqual(r.Program.Ints, oracle.Program) {
		t.Fatal("decoded 917 words differ from the original")
	}
	table, err := parseUTF16JSON(oracle.Table)
	if err != nil {
		t.Fatal(err)
	}
	if r.Program.StringTable == nil || *r.Program.StringTable != table {
		t.Fatal("decoded 917 string units differ from the original")
	}
	if len(UTF16Units(table)) != oracle.TableUnits {
		t.Fatalf("oracle table is %d units, header says %d",
			len(UTF16Units(table)), oracle.TableUnits)
	}
	if len(r.Handlers) != len(oracle.Handlers) {
		t.Fatalf("handler count %d want %d", len(r.Handlers), len(oracle.Handlers))
	}
	for _, h := range oracle.Handlers {
		if r.Handlers[h.Opcode] != h.Source {
			t.Fatalf("917 handler %d differs from the original Proxy output:\n go: %s\n js: %s",
				h.Opcode, r.Handlers[h.Opcode], h.Source)
		}
	}
	// A wrong delayed key must not produce an accepted extraction.
	if _, err = ExtractLiveProfileScript(source, time.UnixMilli(oracle.At),
		uint16(oracle.DelayedKey)+1, profile); err == nil {
		t.Fatal("wrong 917 delayed key produced an accepted extraction")
	}
}
