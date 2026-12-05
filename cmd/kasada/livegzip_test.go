package main

import (
	"encoding/hex"
	"testing"
)

// MEASURED, real Google Chrome 155.0.8059.85 with navigator.webdriver false
// (evidence/2026-10-20/gzip): `new CompressionStream("gzip")` over the single
// byte "a" — which is exactly the input the SDK's compression probe uses, since
// the decoded check records `"c":"a"` — produces 21 bytes:
//
//	1f8b 08 00 00000000 00 13   4b0400   43beb7e8   01000000
//	|    |  |  mtime=0   |  OS=0x13      crc32      isize=1
//	|    |  CM=deflate   XFL=0
//	magic
//
// Our fixture produced 24 bytes with OS byte 0xff and a STORED (uncompressed)
// deflate block. The SDK reads that header directly — the decoded probe result
// is `{"h":"1f8b08000000000000ff","o":255,...,"b":1}` — so both the OS byte and
// the block type were a measurable mismatch against a real browser.
//
// What this test pins is what the probe actually reads: the ten header bytes
// (`h`), the OS byte (`o`) on its own, and that the deflate body is a real
// Huffman block rather than a stored one. The body's exact bits are NOT pinned,
// because of a known difference recorded in gzipStored: zlib sets BFINAL on the
// data block (`4b 04 00`) while Go's flate emits a non-final block plus a
// trailing empty final block (`4a 04 0c 00`), and Go's API does not expose
// BFINAL. Asserting byte-identity here would be asserting something false.
func TestGzipHeaderMatchesRealChromeCompressionStream(t *testing.T) {
	const chromeHeader10 = "1f8b0800000000000013"
	for _, input := range []string{"a", "", "abc"} {
		out := gzipStored([]byte(input))
		if len(out) < 10 {
			t.Fatalf("gzip(%q) too short: %d bytes", input, len(out))
		}
		if got := hex.EncodeToString(out[:10]); got != chromeHeader10 {
			t.Errorf("gzip(%q) header = %s, want %s (real Chrome 155)",
				input, got, chromeHeader10)
		}
	}
}

// The OS byte is read on its own by the probe, so pin it separately: 0x13.
func TestGzipOSByteIsChromes(t *testing.T) {
	out := gzipStored([]byte("a"))
	if out[9] != 0x13 {
		t.Errorf("gzip OS byte = 0x%02x, want 0x13 (measured in real Chrome 155; "+
			"0xff was the old 'unknown' value the probe reported as o:255)", out[9])
	}
}

// The body must be a real deflate block, not the STORED block the fixture used
// to emit. In a deflate block header the two bits above BFINAL are BTYPE:
// 00 = stored, 01 = fixed Huffman, 10 = dynamic. Chrome's "a" body starts 0x4b
// (BTYPE 01); the old stored output started 0x01 (BTYPE 00).
func TestGzipBodyIsNotAStoredBlock(t *testing.T) {
	for _, input := range []string{"a", "abc"} {
		out := gzipStored([]byte(input))
		if len(out) < 11 {
			t.Fatalf("gzip(%q) has no body", input)
		}
		if btype := (out[10] >> 1) & 0x03; btype == 0 {
			t.Errorf("gzip(%q) body BTYPE = %d (stored); real Chrome emits a Huffman block",
				input, btype)
		}
	}
}

// The crc32 and isize trailer were already correct and must stay so.
func TestGzipTrailerMatchesRealChrome(t *testing.T) {
	out := gzipStored([]byte("a"))
	if got := hex.EncodeToString(out[len(out)-8:]); got != "43beb7e801000000" {
		t.Errorf("gzip(\"a\") trailer = %s, want 43beb7e801000000 (real Chrome 155)", got)
	}
}
