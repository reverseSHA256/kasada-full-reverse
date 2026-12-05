package main

import "testing"

// Every one of the five digest inputs the program hashed was the SAME declared
// ramp, domImageByte(i) = (i*7+13)&255: 177,538 bytes of canvas fingerprint
// with 11 distinct byte values and not one real pixel. The 52:1 compression
// ratio was the giveaway; a real browser's is about 23:1.
//
// The program's own 300-op draw sequence was recorded with arguments
// (-mode run-live904-go writes canvas-replay.js) and replayed in Chrome 152 —
// the same headless Chrome whose /tl the live host accepted. These are the
// pixels it actually rendered. All five reads have distinct dimensions, so the
// table is keyed by size rather than by call order.

func TestLiveCanvasPixelsDecodeToTheMeasuredReads(t *testing.T) {
	for _, want := range []struct {
		w, h, bytes, minDistinct int
	}{
		// Floors, not guesses: each is the count real Chrome 155 actually
		// produced for that read. Two of the five are FLAT regions and are
		// legitimately 2 distinct values -- read 0 is a thick black line on
		// transparent, and read 3 is a flat fill. The 48x48 floor used to be 40
		// on the assumption that a low count meant filler; real Chrome renders
		// it flat, so that assumption was wrong and the headless capture it was
		// written against had 58 there. The ramp check below is what actually
		// catches filler.
		{32, 32, 4096, 2},
		{64, 48, 12288, 100},
		{44, 44, 7744, 80},
		{48, 48, 9216, 2},
		{32, 128, 16384, 100},
	} {
		pixels, ok := liveCanvasPixels(want.w, want.h)
		if !ok {
			t.Errorf("no measured pixels for %dx%d", want.w, want.h)
			continue
		}
		if len(pixels) != want.bytes {
			t.Errorf("%dx%d decoded to %d bytes, want %d", want.w, want.h, len(pixels), want.bytes)
			continue
		}
		seen := map[byte]bool{}
		for _, b := range pixels {
			seen[b] = true
		}
		if len(seen) < want.minDistinct {
			t.Errorf("%dx%d has %d distinct byte values, want at least %d — a low "+
				"count means this is filler, not a rendering",
				want.w, want.h, len(seen), want.minDistinct)
		}
		// The old ramp must not survive anywhere in the table.
		ramp := true
		for i := range pixels {
			if pixels[i] != byte((i*7+13)&255) {
				ramp = false
				break
			}
		}
		if ramp {
			t.Errorf("%dx%d is still the synthetic (i*7+13)&255 ramp", want.w, want.h)
		}
	}
}

func TestLiveCanvasPixelsRefusesAnUnmeasuredSize(t *testing.T) {
	// An unmeasured read must report absent so it surfaces rather than being
	// silently filled with invented pixels.
	for _, size := range [][2]int{{1, 1}, {0, 0}, {300, 300}, {32, 33}} {
		if _, ok := liveCanvasPixels(size[0], size[1]); ok {
			t.Errorf("%dx%d was never measured and must not be answered", size[0], size[1])
		}
	}
}
