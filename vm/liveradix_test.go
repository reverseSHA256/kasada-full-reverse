package vm

import "testing"

// Node v24 (V8) reference values for integer and fractional radix conversion,
// from evidence/2026-10-17/numtostring/original/node.json. QJS diverges on
// fractional radixes and is not the oracle here.
func TestLiveDoubleToRadixMatchesV8(t *testing.T) {
	cases := []struct {
		value float64
		radix int
		want  string
	}{
		{255, 16, "ff"}, {255, 2, "11111111"}, {0, 16, "0"}, {35, 36, "z"}, {-255, 16, "-ff"},
		{123, 10, "123"},
		{0.5, 2, "0.1"}, {3.25, 2, "11.01"}, {255.5, 16, "ff.8"},
		{1e21, 16, "3635c9adc5dea00000"},
		{0.00001, 16, "0.0000a7c5ac471b4788"},
		{1, 16, "1"},
	}
	for _, c := range cases {
		if got := liveDoubleToRadix(c.value, c.radix); got != c.want {
			t.Errorf("(%v).toString(%d) = %q, want %q", c.value, c.radix, got, c.want)
		}
	}
}
