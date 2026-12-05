package vm

import (
	"math"
	"math/big"
	"sync"
)

// The default Node/Darwin native profile uses std::pow, not V8's legacy pow.
// Compute finite powers at guard precision so ordinary outputs are rounded
// directly to binary64, avoiding Go math.Pow's intermediate rounding. Exact
// differential vectors constrain this profile; no universal libm bit equality
// is inferred from the numerical algorithm alone.
const livePowPrecision uint = 320

var livePowLog2Once sync.Once
var livePowLog2Value *big.Float

func livePowFloat() *big.Float {
	return new(big.Float).SetPrec(livePowPrecision).SetMode(big.ToNearestEven)
}
func livePowInt(n int64) *big.Float { return livePowFloat().SetInt64(n) }
func livePowAtanh(z *big.Float) *big.Float {
	term := livePowFloat().Set(z)
	sum := livePowFloat().Set(z)
	square := livePowFloat().Mul(z, z)
	for k := int64(3); ; k += 2 {
		term.Mul(term, square)
		part := livePowFloat().Quo(term, livePowInt(k))
		sum.Add(sum, part)
		if part.Sign() == 0 || part.MantExp(nil) < -int(livePowPrecision)-8 {
			break
		}
	}
	return sum.Mul(sum, livePowInt(2))
}
func livePowLog2() *big.Float {
	livePowLog2Once.Do(func() { livePowLog2Value = livePowAtanh(livePowFloat().Quo(livePowInt(1), livePowInt(3))) })
	return livePowLog2Value
}
func livePowLog(x float64) *big.Float {
	m, exponent := math.Frexp(x)
	m *= 2
	exponent--
	numerator := livePowFloat().Sub(livePowFloat().SetFloat64(m), livePowInt(1))
	denominator := livePowFloat().Add(livePowFloat().SetFloat64(m), livePowInt(1))
	z := livePowFloat().Quo(numerator, denominator)
	return livePowFloat().Add(livePowAtanh(z), livePowFloat().Mul(livePowInt(int64(exponent)), livePowLog2()))
}
func livePowFinite(x, y float64) float64 {
	z := livePowFloat().Mul(livePowFloat().SetFloat64(y), livePowLog(x))
	approx, _ := z.Float64()
	if approx > 710 {
		return math.Inf(1)
	}
	if approx < -750 {
		return 0
	}
	quotient := livePowFloat().Quo(z, livePowLog2())
	q, _ := quotient.Float64()
	n := int(math.Round(q))
	remainder := livePowFloat().Sub(z, livePowFloat().Mul(livePowInt(int64(n)), livePowLog2()))
	sum, term := livePowInt(1), livePowInt(1)
	for k := int64(1); ; k++ {
		term.Mul(term, remainder)
		term.Quo(term, livePowInt(k))
		sum.Add(sum, term)
		if term.Sign() == 0 || term.MantExp(nil) < -int(livePowPrecision)-8 {
			break
		}
	}
	value, _ := sum.SetMantExp(sum, n).Float64()
	return value
}
func liveMathPow(x, y float64) float64 {
	if y == 0 {
		return 1
	}
	if math.IsNaN(x) || math.IsNaN(y) {
		return liveCanonicalNaN()
	}
	ax := math.Abs(x)
	odd := math.Abs(y) < 9007199254740992 && math.Trunc(y) == y && int64(y)&1 != 0
	if math.IsInf(y, 0) {
		if ax == 1 {
			return liveCanonicalNaN()
		}
		if (ax > 1) == (y > 0) {
			return math.Inf(1)
		}
		return 0
	}
	if x == 0 || math.IsInf(x, 0) {
		result := 0.
		if (x == 0 && y < 0) || (math.IsInf(x, 0) && y > 0) {
			result = math.Inf(1)
		}
		if math.Signbit(x) && odd {
			result = math.Copysign(result, -1)
		}
		return result
	}
	if x < 0 && math.Trunc(y) != y {
		return liveCanonicalNaN()
	}
	if y == 1 {
		return x
	}
	if y == 2 {
		return float64(x * x)
	}
	if y == 0.5 {
		return math.Sqrt(x + 0)
	}
	if ax == 1 {
		if x < 0 && odd {
			return -1
		}
		return 1
	}
	result := livePowFinite(ax, y)
	if x < 0 && odd {
		return -result
	}
	return result
}
