package vm

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"
)

// Build j-1.2.917 was served on 2026-10-20 in place of 904. Its decoder keeps
// the 904 MECHANISM and only moves constants; that was established by reading
// both sources through the same anchored patterns
// (evidence/2026-10-20/refetch-917/profile-markers.json):
//
//	                     904                      917
//	g                    [38,40,20,44,6,22]       [6,48,40,46,44,4]
//	checksum             19 words / 3307601149    21 words / 322100964
//	FNV basis, prime     2166136261, 16777619     unchanged
//	bucket factor a      12                       3
//	alphabet base        47                       39
//	pool base/mod/count  49 / 25 / 186            45 / 21 / 185
//	constant key C       72                       13
//	unit transform       &4294967232 | *41&63     unchanged
//	record offset        [c+L.indexOf(".")]^H     unchanged
//
// The tag MEANINGS were probed in the ORIGINAL 917 U reader under Node
// (evidence/2026-10-20/refetch-917/u-tags-917.json): 4 null, 6 double,
// 40 string, 44 false, 46 true, 48 undefined. Note the positional order
// differs from 904's, so the meanings are observed per build and never
// inferred from g's layout.

func readLiveFixture(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		t.Skipf("private live fixture unavailable: %s", path)
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func read904Source(t *testing.T) string {
	return readLiveFixture(t, "../evidence/2026-10-19/src904/ips-904.js")
}

func read917Source(t *testing.T) string {
	return readLiveFixture(t, "../evidence/2026-10-20/refetch-917/ips-j-1_2_917.js")
}

type live904OracleFixture struct {
	At           int64   `json:"at"`
	DelayedKey   int     `json:"delayedKey"`
	Bucket       int64   `json:"bucket"`
	StringOffset int     `json:"stringOffset"`
	Program      []int64 `json:"program"`
}

func load904OracleFixture(t *testing.T) live904OracleFixture {
	t.Helper()
	b, err := os.ReadFile("../evidence/2026-10-19/ips904/oracle-904.json")
	if os.IsNotExist(err) {
		t.Skip("private 904 oracle unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	var o live904OracleFixture
	if err = json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	return o
}

// The 917 stream was fetched at 03:16Z on 2026-10-20. Math.round(now/18000081)
// buckets roughly five hours, so this instant selects the fetched bucket.
var at917 = time.Date(2026, 10, 20, 3, 16, 0, 0, time.UTC)

func TestLive917OperandTagsMatchTheOriginalReaderProbe(t *testing.T) {
	want := LiveOperandTags{String: 40, Double: 6, True: 46, False: 44, Null: 4, Undefined: 48}
	if got := Live917OperandTags(); got != want {
		t.Fatalf("917 tags %+v want %+v", got, want)
	}
	// 904's table must be untouched by the generalisation.
	want904 := LiveOperandTags{String: 6, Double: 40, True: 22, False: 20, Null: 38, Undefined: 44}
	if got := Live904OperandTags(); got != want904 {
		t.Fatalf("904 tags %+v want %+v", got, want904)
	}
}

func TestLiveDecoderProfileCarriesTheMeasuredConstants(t *testing.T) {
	p904, p917 := Live904Profile(), Live917Profile()
	if p904.Build != "j-1.2.904" || p917.Build != "j-1.2.917" {
		t.Fatalf("build names %q / %q", p904.Build, p917.Build)
	}
	if p904.BucketFactor != 12 || p917.BucketFactor != 3 {
		t.Fatalf("bucket factors %d / %d", p904.BucketFactor, p917.BucketFactor)
	}
	if p904.ChecksumWords != 19 || p917.ChecksumWords != 21 {
		t.Fatalf("checksum windows %d / %d", p904.ChecksumWords, p917.ChecksumWords)
	}
	if p904.Checksum != 3307601149 || p917.Checksum != 322100964 {
		t.Fatalf("checksums %d / %d", p904.Checksum, p917.Checksum)
	}
	if p904.PoolCount != 186 || p917.PoolCount != 185 {
		t.Fatalf("pool counts %d / %d", p904.PoolCount, p917.PoolCount)
	}
	if p904.ConstKey != 72 || p917.ConstKey != 13 {
		t.Fatalf("constant keys %d / %d", p904.ConstKey, p917.ConstKey)
	}
	// The string record tag must agree with that build's probed tag table.
	if p904.Tags.String != 6 || p917.Tags.String != 40 {
		t.Fatalf("string tags %d / %d", p904.Tags.String, p917.Tags.String)
	}
}

func TestDetectLiveDecoderProfileIdentifiesBuildFromSource(t *testing.T) {
	p, err := DetectLiveDecoderProfile(read904Source(t))
	if err != nil || p.Build != "j-1.2.904" {
		t.Fatalf("904 source detected as %q, err %v", p.Build, err)
	}
	p, err = DetectLiveDecoderProfile(read917Source(t))
	if err != nil || p.Build != "j-1.2.917" {
		t.Fatalf("917 source detected as %q, err %v", p.Build, err)
	}
	// An unseen build must be refused rather than decoded as a known one.
	if _, err = DetectLiveDecoderProfile("var g=[1,2,3,4,5,6];f=1;s.length===7"); err == nil {
		t.Fatal("an unseen decoder profile was accepted")
	}
}

func TestLive904DecodeThroughProfileMatchesTheOriginalOracle(t *testing.T) {
	oracle := load904OracleFixture(t)
	r, err := ExtractLiveProfileScript(read904Source(t), time.UnixMilli(oracle.At),
		uint16(oracle.DelayedKey), Live904Profile())
	if err != nil {
		t.Fatal(err)
	}
	if r.Bucket != oracle.Bucket {
		t.Fatalf("bucket %d want %d", r.Bucket, oracle.Bucket)
	}
	if r.StringOffset != oracle.StringOffset {
		t.Fatalf("string offset %d want %d", r.StringOffset, oracle.StringOffset)
	}
	if !reflect.DeepEqual(r.Program.Ints, oracle.Program) {
		t.Fatalf("profile path decoded %d words, oracle has %d",
			len(r.Program.Ints), len(oracle.Program))
	}
	if len(r.Handlers) != 186 {
		t.Fatalf("904 handlers %d want 186", len(r.Handlers))
	}
}

func TestLive917ProgramDecodePassesTheTwentyOneWordChecksum(t *testing.T) {
	source := read917Source(t)
	r, err := DecodeLiveProfileProgram(source, at917, Live917Profile())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Program.Ints) < 200000 {
		t.Fatalf("917 program only %d words", len(r.Program.Ints))
	}
	if r.Program.StringTable == nil || len(*r.Program.StringTable) == 0 {
		t.Fatal("917 string record not recovered")
	}
	if r.StringOffset <= 0 {
		t.Fatalf("917 string offset %d", r.StringOffset)
	}
	// A wrong bucket must be rejected by the checksum, not decoded to noise.
	if _, err = DecodeLiveProfileProgram(source, time.UnixMilli(0), Live917Profile()); err == nil {
		t.Fatal("wrong time bucket bypassed the 21-word checksum")
	}
	// The 904 profile must refuse a 917 source.
	if _, err = DecodeLiveProfileProgram(source, at917, Live904Profile()); err == nil {
		t.Fatal("904 profile accepted a 917 source")
	}
}

func TestBruteForceLiveDelayedKeyRecovers904Key(t *testing.T) {
	if testing.Short() {
		t.Skip("65,536-key search")
	}
	keys, err := BruteForceLiveDelayedKey(read904Source(t), Live904Profile())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(keys, []uint16{652}) {
		t.Fatalf("904 delayed key search returned %v, want exactly [652]", keys)
	}
}

// The profile-driven path must reproduce the dedicated 904 extractor exactly,
// including every handler SOURCE. An earlier version of this file compared only
// the handler count, which let a refactor change handler text undetected.
func TestLiveProfilePathMatchesTheDedicated904Extractor(t *testing.T) {
	source := read904Source(t)
	oracle := load904OracleFixture(t)
	at := time.UnixMilli(oracle.At)
	want, err := ExtractLive904Script(source, at, uint16(oracle.DelayedKey))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ExtractLiveProfileScript(source, at, uint16(oracle.DelayedKey), Live904Profile())
	if err != nil {
		t.Fatal(err)
	}
	if got.Bucket != want.Bucket || got.StringOffset != want.StringOffset ||
		got.OriginalWords != want.OriginalWords {
		t.Fatalf("header differs: bucket %d/%d offset %d/%d words %d/%d",
			got.Bucket, want.Bucket, got.StringOffset, want.StringOffset,
			got.OriginalWords, want.OriginalWords)
	}
	if !reflect.DeepEqual(got.Program.Ints, want.Program.Ints) {
		t.Fatal("profile path decoded different program words")
	}
	if *got.Program.StringTable != *want.Program.StringTable {
		t.Fatal("profile path decoded a different string table")
	}
	if len(got.Handlers) != len(want.Handlers) {
		t.Fatalf("handler count %d want %d", len(got.Handlers), len(want.Handlers))
	}
	for i := range want.Handlers {
		if got.Handlers[i] != want.Handlers[i] {
			t.Fatalf("handler %d differs between the two paths:\n profile: %.120s\n legacy:  %.120s",
				i, got.Handlers[i], want.Handlers[i])
		}
	}
}
