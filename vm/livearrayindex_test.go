package vm

import (
	"math/rand"
	"strconv"
	"testing"
)

func TestLiveArrayIndexMatchesStrconv(t *testing.T) {
	reference := func(text string) bool {
		n, err := strconv.ParseUint(text, 10, 32)
		return err == nil && n < 1<<32-1 && strconv.FormatUint(n, 10) == text
	}
	cases := []string{"", "0", "00", "01", "1", "9", "10", "length", "-1", "+1", " 1", "1 ", "1.0", "1e3",
		"4294967294", "4294967295", "4294967296", "9999999999", "10000000000", "0x10", "1_0", "١", "NaN"}
	rng := rand.New(rand.NewSource(1))
	const alphabet = "0123456789-+.eEx _a"
	for i := 0; i < 200000; i++ {
		b := make([]byte, rng.Intn(12))
		for j := range b {
			if rng.Intn(4) == 0 {
				b[j] = alphabet[rng.Intn(len(alphabet))]
			} else {
				b[j] = byte('0' + rng.Intn(10))
			}
		}
		cases = append(cases, string(b), strconv.FormatUint(uint64(rng.Uint32()), 10))
	}
	for _, text := range cases {
		n, ok := liveArrayIndex(text)
		if ok != reference(text) {
			t.Fatalf("liveArrayIndex(%q) ok=%v, strconv says %v", text, ok, !ok)
		}
		if ok {
			if want, _ := strconv.ParseUint(text, 10, 32); n != want {
				t.Fatalf("liveArrayIndex(%q) = %d, want %d", text, n, want)
			}
		}
	}
}
