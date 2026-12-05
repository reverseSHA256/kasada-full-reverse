package main

import "testing"

// Chrome's measured round trip (decrypted real /tl body row 401).
func TestLiveRoundTripPixelMatchesChrome(t *testing.T) {
	in := [][4]byte{{10, 20, 30, 40}, {255, 128, 64, 1}, {200, 100, 50, 2}, {123, 231, 89, 5}}
	want := [][4]byte{{13, 19, 32, 40}, {255, 255, 0, 1}, {255, 128, 0, 2}, {102, 255, 102, 5}}
	for i := range in {
		if got := liveRoundTripPixel(in[i]); got != want[i] {
			t.Errorf("%v -> %v, want %v", in[i], got, want[i])
		}
	}
}
