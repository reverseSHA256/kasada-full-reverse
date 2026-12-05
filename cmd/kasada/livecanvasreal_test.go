package main

import "testing"

// liveCanvasRealDistinct is the number of DISTINCT byte values in each canvas
// read, measured in REAL Google Chrome 155 on this machine by replaying the
// SDK's own canvas operation sequence (evidence/2026-10-20/real-canvas/).
//
// Distinct-value count is used rather than the full pixel array because it is
// a compact property that still changes whenever the rasteriser changes: a
// different GPU, driver or browser build produces different anti-aliasing and
// therefore a different number of distinct bytes. Two reads are flat fills
// (distinct 2 — the fill colour and the zero background), and the three that
// draw text and curves are where a rasteriser difference shows.
//
// If this test fails, the committed canvas table was captured in a DIFFERENT
// browser or on different graphics than the machine we claim to be, which is
// exactly the situation §2.7 found for the global tables.
var liveCanvasRealDistinct = map[string]int{
	"32x32":  2,
	"64x48":  162,
	"44x44":  103,
	"48x48":  2,
	"32x128": 119,
}

// liveCanvasRealLength is each read's byte length, which is width*height*4 and
// so is fixed by the read size rather than by the renderer. It guards the
// table against a truncated or mis-keyed entry.
var liveCanvasRealLength = map[string]int{
	"32x32":  4096,
	"64x48":  12288,
	"44x44":  7744,
	"48x48":  9216,
	"32x128": 16384,
}

func TestCommittedCanvasPixelsMatchRealChrome(t *testing.T) {
	sizes := map[string][2]int{
		"32x32": {32, 32}, "64x48": {64, 48}, "44x44": {44, 44},
		"48x48": {48, 48}, "32x128": {32, 128},
	}
	for key, size := range sizes {
		pixels, ok := liveCanvasPixels(size[0], size[1])
		if !ok {
			t.Errorf("%s: the canvas table has no measurement for this read size", key)
			continue
		}
		if want := liveCanvasRealLength[key]; len(pixels) != want {
			t.Errorf("%s: table holds %d bytes, want %d (width*height*4)",
				key, len(pixels), want)
			continue
		}
		seen := map[byte]bool{}
		for _, b := range pixels {
			seen[b] = true
		}
		if want := liveCanvasRealDistinct[key]; len(seen) != want {
			t.Errorf("%s: table has %d distinct byte values, real Chrome 155 on this "+
				"machine produced %d — the committed pixels came from a different "+
				"browser or different graphics", key, len(seen), want)
		}
	}
}
