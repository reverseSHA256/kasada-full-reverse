package vm

import (
	"math"
	"testing"
)

// The fast path of toUint32 must agree with the ECMAScript definition
// (truncate, then modulo 2^32) on every class of input.
func TestToUint32FastPathMatchesDefinition(t *testing.T) {
	slow := func(f float64) uint32 {
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0
		}
		m := math.Mod(math.Trunc(f), 4294967296)
		if m < 0 {
			m += 4294967296
		}
		return uint32(m)
	}
	cases := []float64{0, math.Copysign(0, -1), 1, -1, 0.5, -0.5, 1.9, -1.9, 2147483647, 2147483648, -2147483648, -2147483649,
		4294967295, 4294967296, 4294967297, -4294967295, -4294967296, -4294967297, 1e15, -1e15, 9.1e18, -9.1e18,
		9.3e18, -9.3e18, 1e300, -1e300, math.NaN(), math.Inf(1), math.Inf(-1), 123456789.75, -123456789.75,
		float64(1 << 53), -float64(1 << 53), 6.5e9, -6.5e9}
	for i := 0; i < 2000; i++ {
		cases = append(cases, float64(int64(i)*2654435761-3000000000)+0.25)
	}
	for _, f := range cases {
		if got, want := toUint32(f), slow(f); got != want {
			t.Fatalf("toUint32(%v) = %d, want %d", f, got, want)
		}
	}
}
