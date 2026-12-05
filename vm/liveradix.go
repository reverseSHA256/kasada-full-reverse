package vm

import (
	"math"
	"strings"
)

// liveDoubleToRadix ports V8's DoubleToRadixCString (src/numbers/conversions.cc,
// BSD-licensed) for Number.prototype.toString(radix) with 2<=radix<=36 and a
// finite value. Verified against Node v24 in
// evidence/2026-10-17/numtostring/original/. QJS is non-conformant for
// fractional radixes; Node/V8 (the Chrome target) is the oracle.
func liveDoubleToRadix(value float64, radix int) string {
	if value == 0 {
		return "0"
	}
	negative := false
	if value < 0 {
		negative = true
		value = -value
	}
	const digits = "0123456789abcdefghijklmnopqrstuvwxyz"
	// Split into integer and fractional parts.
	integer := math.Floor(value)
	fraction := value - integer
	delta := 0.5 * (nextDouble(value) - value)
	if delta <= 0 {
		delta = math.SmallestNonzeroFloat64
	}

	var fracBuf strings.Builder
	if fraction >= delta {
		fracBuf.WriteByte('.')
		for {
			fraction *= float64(radix)
			delta *= float64(radix)
			digit := int(math.Floor(fraction))
			fraction -= float64(digit)
			fracBuf.WriteByte(digits[digit])
			if fraction > 0.5 || (fraction == 0.5 && (digit&1) != 0) {
				if fraction+delta > 1 {
					// Round up: propagate carry through the fractional digits,
					// then the integer part if it overflows.
					s := []byte(fracBuf.String())
					for {
						last := len(s) - 1
						if s[last] == '.' {
							// carry into integer part
							s = s[:last]
							integer += 1
							break
						}
						idx := strings.IndexByte(digits, s[last])
						if idx+1 < radix {
							s[last] = digits[idx+1]
							break
						}
						s = s[:last]
					}
					fracBuf.Reset()
					fracBuf.Write(s)
					break
				}
			}
			if fraction < delta {
				break
			}
		}
	}

	var intBuf []byte
	if integer == 0 {
		intBuf = []byte{'0'}
	} else {
		// Use exact integer division while it fits, else double arithmetic.
		for integer >= 1 {
			rem := math.Mod(integer, float64(radix))
			integer = math.Floor(integer / float64(radix))
			intBuf = append(intBuf, digits[int(rem)])
		}
		// reverse
		for i, j := 0, len(intBuf)-1; i < j; i, j = i+1, j-1 {
			intBuf[i], intBuf[j] = intBuf[j], intBuf[i]
		}
	}
	out := string(intBuf) + fracBuf.String()
	if negative {
		out = "-" + out
	}
	return out
}

func nextDouble(v float64) float64 { return math.Nextafter(v, math.Inf(1)) }
