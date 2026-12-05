package vm

import (
	"fmt"
	"math"
	"math/bits"
)

func liveMathRound(x float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) || x == 0 {
		return x
	}
	f := math.Floor(x)
	if x-f >= 0.5 {
		f++
	}
	if f == 0 && x < 0 {
		return math.Copysign(0, -1)
	}
	return f
}
func (r *LiveCoreRealm) mathHypot(args []LiveValue) (float64, error) {
	values := make([]float64, 0, len(args))
	max := 0.
	nan, infinite := false, false
	for _, arg := range args {
		v, err := r.Coercion.ToNumber(arg)
		if err != nil {
			return 0, err
		}
		v = math.Abs(v)
		values = append(values, v)
		if math.IsNaN(v) {
			nan = true
		} else if math.IsInf(v, 1) {
			infinite = true
		} else if v > max {
			max = v
		}
	}
	if infinite {
		return math.Inf(1), nil
	}
	if nan {
		return liveCanonicalNaN(), nil
	}
	if max == 0 {
		return 0, nil
	}
	sum, compensation := 0., 0.
	for _, v := range values {
		scaled := v / max
		product := float64(scaled * scaled)
		summand := product - compensation
		preliminary := sum + summand
		compensation = (preliminary - sum) - summand
		sum = preliminary
	}
	return math.Sqrt(sum) * max, nil
}
func (r *LiveCoreRealm) installMath() error {
	for _, constant := range []struct {
		name  string
		value float64
	}{{"E", math.E}, {"LN2", math.Ln2}, {"LN10", math.Ln10}, {"LOG2E", math.Log2E}, {"LOG10E", math.Log10E}, {"PI", math.Pi}, {"SQRT1_2", math.Sqrt2 / 2}} {
		if _, err := r.Math.DefineOwnProperty(LivePrimitive(String(constant.name)), LiveProperty{Value: LivePrimitive(Number(constant.value))}); err != nil {
			return err
		}
	}
	if _, err := r.Math.DefineOwnProperty(LiveToStringTagKey(), LiveProperty{Value: LivePrimitive(String("Math")), Configurable: true}); err != nil {
		return err
	}
	for _, method := range []struct {
		name      string
		operation func(float64) float64
	}{{"abs", math.Abs}, {"ceil", math.Ceil}, {"floor", math.Floor}, {"round", liveMathRound}, {"trunc", math.Trunc}, {"sign", func(n float64) float64 {
		if math.IsNaN(n) || n == 0 {
			return n
		}
		if n < 0 {
			return -1
		}
		return 1
	}}} {
		operation := method.operation
		function, err := r.NativeFunction(method.name, 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			n, err := r.Coercion.ToNumber(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			return LivePrimitive(Number(operation(n))), nil
		})
		if err != nil {
			return err
		}
		if err = r.define(r.Math, method.name, LiveValue{Object: function}); err != nil {
			return err
		}
	}
	// Math.clz32: ToUint32 then count leading zeros, so NaN, the infinities, the
	// zeros and any value whose ToUint32 is 0 give 32. Observed in Node
	// (baseline) and goja; goja returns 0 for 1e300 because its ToUint32 is
	// non-conformant above 2^63 (already recorded). Fixture:
	// vm/testdata/livemathextra-original.json.
	clz32, err := r.NativeFunction("clz32", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		n, err := r.Coercion.ToNumber(liveArgument(args, 0))
		if err != nil {
			return LiveValue{}, err
		}
		return LivePrimitive(Number(float64(bits.LeadingZeros32(toUint32(n))))), nil
	})
	if err != nil {
		return err
	}
	if err = r.define(r.Math, "clz32", LiveValue{Object: clz32}); err != nil {
		return err
	}
	// The 904 data decoder reads Math.imul and calls it with its hash state.
	// Convert left, then right, before multiplying modulo 2^32; ordinary
	// binary64 multiplication loses low bits for large 32-bit operands.
	// Original V8 observations: testdata/livemathimul-original.json.
	imul, err := r.NativeFunction("imul", 2, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		x, err := r.Coercion.ToNumber(liveArgument(args, 0))
		if err != nil {
			return LiveValue{}, err
		}
		y, err := r.Coercion.ToNumber(liveArgument(args, 1))
		if err != nil {
			return LiveValue{}, err
		}
		return LivePrimitive(Number(float64(int32(toUint32(x) * toUint32(y))))), nil
	})
	if err != nil {
		return err
	}
	if err = r.define(r.Math, "imul", LiveValue{Object: imul}); err != nil {
		return err
	}
	// Single-argument Math methods beyond the simple rounding family. Every
	// result is compared against Node bit for bit
	// (vm/testdata/livemathextra-original.json); these are float
	// fingerprint probes, so the last mantissa bit matters.
	// nan policy, observed per method in Node: "canonical" always reports the
	// quiet NaN with a zero payload; "domain" reports fdlibm.s invalid-operation
	// NaN (0x7ff4000000000000) for a finite argument outside the domain but the
	// canonical NaN when the argument is already NaN; "invalid" always reports
	// the invalid-operation NaN.
	for _, item := range []struct {
		name      string
		operation func(float64) float64
		nan       string
	}{
		{"acos", math.Acos, "invalid"}, {"asin", math.Asin, "invalid"}, {"atanh", math.Atanh, "invalid"},
		{"acosh", math.Acosh, "domain"}, {"log1p", math.Log1p, "domain"}, {"log2", math.Log2, "domain"},
		{"asinh", math.Asinh, "canonical"}, {"atan", math.Atan, "canonical"}, {"cbrt", math.Cbrt, "canonical"},
		{"cos", math.Cos, "canonical"}, {"cosh", math.Cosh, "canonical"}, {"exp", math.Exp, "canonical"},
		{"expm1", math.Expm1, "canonical"}, {"log10", math.Log10, "canonical"}, {"sin", math.Sin, "canonical"},
		{"sinh", math.Sinh, "canonical"}, {"sqrt", math.Sqrt, "canonical"}, {"tan", math.Tan, "canonical"},
		{"tanh", math.Tanh, "canonical"},
		{"fround", func(x float64) float64 { return float64(float32(x)) }, "canonical"},
	} {
		operation, policy := item.operation, item.nan
		f, err := r.NativeFunction(item.name, 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			n, err := r.Coercion.ToNumber(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			result := operation(n)
			if math.IsNaN(result) {
				switch {
				case policy == "invalid", policy == "domain" && !math.IsNaN(n):
					result = math.Float64frombits(0x7ff4000000000000)
				default:
					result = liveCanonicalNaN()
				}
			}
			return LivePrimitive(Number(result)), nil
		})
		if err != nil {
			return err
		}
		if err = r.define(r.Math, item.name, LiveValue{Object: f}); err != nil {
			return err
		}
	}
	// Math.log. Observed in Node (baseline): NaN in gives the canonical quiet
	// NaN, any negative input (including -Infinity) gives a NaN with payload
	// 0x7ff4000000000000, both zeros give -Infinity and 1 gives +0. goja returns
	// its own NaN payload for every NaN case, which is recorded, not matched.
	logFn, err := r.NativeFunction("log", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		n, err := r.Coercion.ToNumber(liveArgument(args, 0))
		if err != nil {
			return LiveValue{}, err
		}
		switch {
		case math.IsNaN(n):
			return LivePrimitive(Number(liveCanonicalNaN())), nil
		case n < 0:
			// Domain error: fdlibm.s invalid-operation NaN, not the canonical one.
			return LivePrimitive(Number(math.Float64frombits(0x7ff4000000000000))), nil
		case n == 0:
			return LivePrimitive(Number(math.Inf(-1))), nil
		case math.IsInf(n, 1):
			return LivePrimitive(Number(math.Inf(1))), nil
		}
		return LivePrimitive(Number(math.Log(n))), nil
	})
	if err != nil {
		return err
	}
	if err = r.define(r.Math, "log", LiveValue{Object: logFn}); err != nil {
		return err
	}
	pow, err := r.NativeFunction("pow", 2, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		x, err := r.Coercion.ToNumber(liveArgument(args, 0))
		if err != nil {
			return LiveValue{}, err
		}
		y, err := r.Coercion.ToNumber(liveArgument(args, 1))
		if err != nil {
			return LiveValue{}, err
		}
		if r.LegacyMathPow {
			return LivePrimitive(Number(liveLegacyPow(x, y))), nil
		}
		return LivePrimitive(Number(liveMathPow(x, y))), nil
	})
	if err != nil {
		return err
	}
	if err = r.define(r.Math, "pow", LiveValue{Object: pow}); err != nil {
		return err
	}
	for _, name := range []string{"min", "max"} {
		name := name
		function, err := r.NativeFunction(name, 2, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			result := math.Inf(1)
			if name == "max" {
				result = math.Inf(-1)
			}
			nan := false
			for _, arg := range args {
				n, err := r.Coercion.ToNumber(arg)
				if err != nil {
					return LiveValue{}, err
				}
				if math.IsNaN(n) {
					nan = true
					continue
				}
				if name == "min" {
					if n < result || n == 0 && result == 0 && math.Signbit(n) {
						result = n
					}
				} else if n > result || n == 0 && result == 0 && !math.Signbit(n) {
					result = n
				}
			}
			if nan {
				result = liveCanonicalNaN()
			}
			return LivePrimitive(Number(result)), nil
		})
		if err != nil {
			return err
		}
		if err = r.define(r.Math, name, LiveValue{Object: function}); err != nil {
			return err
		}
	}
	hypot, err := r.NativeFunction("hypot", 2, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		n, err := r.mathHypot(args)
		return LivePrimitive(Number(n)), err
	})
	if err != nil {
		return err
	}
	if err = r.define(r.Math, "hypot", LiveValue{Object: hypot}); err != nil {
		return err
	}
	random, err := r.NativeFunction("random", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) {
		if r.Random == nil {
			return LiveValue{}, fmt.Errorf("Math.random host source is not installed")
		}
		n := r.Random()
		if math.IsNaN(n) || n < 0 || n >= 1 {
			return LiveValue{}, fmt.Errorf("Math.random host returned an invalid value")
		}
		return LivePrimitive(Number(n)), nil
	})
	if err != nil {
		return err
	}
	if err = r.define(r.Math, "random", LiveValue{Object: random}); err != nil {
		return err
	}
	return nil
}
