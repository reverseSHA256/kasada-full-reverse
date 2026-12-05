// Adapted to Go from nodejs/node v24.21.0, deps/v8/src/base/ieee754.cc
// (v8::base::ieee754::legacy::pow). The pinned source digest is retained in
// evidence/2026-10-16/boxing/native-math-source/manifest.json.
//
// Copyright (C) 1993 by Sun Microsystems, Inc. All rights reserved.
// Developed at SunSoft, a Sun Microsystems, Inc. business.
// Permission to use, copy, modify, and distribute this software is freely
// granted, provided that this notice is preserved.
//
// Copyright 2014, 2016 the V8 project authors. All rights reserved.
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
// * Redistributions of source code must retain the above copyright notice,
//   this list of conditions and the following disclaimer.
// * Redistributions in binary form must reproduce the above copyright notice,
//   this list of conditions and the following disclaimer in the documentation
//   and/or other materials provided with the distribution.
// * Neither the name of Google Inc. nor the names of its contributors may be
//   used to endorse or promote products derived from this software without
//   specific prior written permission.
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

package vm

import "math"

// liveLegacyPow preserves the pinned legacy V8 operation order, including split
// logarithm/exponent pieces and bit truncation. Go math.Pow uses a different
// algorithm and disagrees even on finite integer and half-integer exponents.
func liveLegacyPow(x, y float64) float64 {
	const (
		l1     = 5.99999999999994648725e-01
		l2     = 4.28571428578550184252e-01
		l3     = 3.33333329818377432918e-01
		l4     = 2.72728123808534006489e-01
		l5     = 2.30660745775561754067e-01
		l6     = 2.06975017800338417784e-01
		p1     = 1.66666666666666019037e-01
		p2     = -2.77777777770155933842e-03
		p3     = 6.61375632143793436117e-05
		p4     = -1.65339022054652515390e-06
		p5     = 4.13813679705723846039e-08
		lg2    = 6.93147180559945286227e-01
		lg2H   = 6.93147182464599609375e-01
		lg2L   = -1.90465429995776804525e-09
		ovt    = 8.0085662595372944372e-17
		cp     = 9.61796693925975554329e-01
		cpH    = 9.61796700954437255859e-01
		cpL    = -7.02846165095275826516e-09
		ivln2  = 1.44269504088896338700
		ivln2H = 1.44269502162933349609
		ivln2L = 1.92596299112661746887e-08
	)
	bp := [2]float64{1, 1.5}
	dpH := [2]float64{0, 5.84962487220764160156e-01}
	dpL := [2]float64{0, 1.35003920212974897128e-08}
	hi := func(v float64) int32 { return int32(math.Float64bits(v) >> 32) }
	low := func(v float64) uint32 { return uint32(math.Float64bits(v)) }
	setHi := func(v float64, h int32) float64 {
		return math.Float64frombits(math.Float64bits(v)&0xffffffff | uint64(uint32(h))<<32)
	}
	chop := func(v float64) float64 { return math.Float64frombits(math.Float64bits(v) & 0xffffffff00000000) }
	// Explicit float conversion requires separate rounding, preventing fused
	// multiply/add rewrites that alter the original native algorithm's bits.
	mul := func(a, b float64) float64 { return float64(a * b) }
	hx, hy := hi(x), hi(y)
	lx, ly := low(x), low(y)
	ix, iy := hx&0x7fffffff, hy&0x7fffffff
	if uint32(iy)|ly == 0 {
		return 1
	}
	if ix > 0x7ff00000 || ix == 0x7ff00000 && lx != 0 || iy > 0x7ff00000 || iy == 0x7ff00000 && ly != 0 {
		return x + y
	}
	yisint := int32(0)
	if hx < 0 {
		if iy >= 0x43400000 {
			yisint = 2
		} else if iy >= 0x3ff00000 {
			k := (iy >> 20) - 0x3ff
			if k > 20 {
				j := ly >> uint(52-k)
				if j<<uint(52-k) == ly {
					yisint = 2 - int32(j&1)
				}
			} else if ly == 0 {
				j := iy >> uint(20-k)
				if j<<uint(20-k) == iy {
					yisint = 2 - (j & 1)
				}
			}
		}
	}
	if ly == 0 {
		if iy == 0x7ff00000 {
			if uint32(ix-0x3ff00000)|lx == 0 {
				return y - y
			}
			if ix >= 0x3ff00000 {
				if hy >= 0 {
					return y
				}
				return 0
			}
			if hy < 0 {
				return -y
			}
			return 0
		}
		if iy == 0x3ff00000 {
			if hy < 0 {
				return 1 / x
			}
			return x
		}
		if hy == 0x40000000 {
			return mul(x, x)
		}
		if hy == 0x3fe00000 && hx >= 0 {
			return math.Sqrt(x)
		}
	}
	ax := math.Abs(x)
	if lx == 0 && (ix == 0x7ff00000 || ix == 0 || ix == 0x3ff00000) {
		z := ax
		if hy < 0 {
			z = 1 / z
		}
		if hx < 0 {
			if (ix-0x3ff00000)|yisint == 0 {
				return liveCanonicalNaN()
			}
			if yisint == 1 {
				z = -z
			}
		}
		return z
	}
	n := (hx >> 31) + 1
	if n|yisint == 0 {
		return liveCanonicalNaN()
	}
	s := 1.
	if n|(yisint-1) == 0 {
		s = -1
	}
	var t1, t2 float64
	if iy > 0x41e00000 {
		if iy > 0x43f00000 {
			if ix <= 0x3fefffff {
				if hy < 0 {
					return math.Inf(1)
				}
				return 0
			}
			if ix >= 0x3ff00000 {
				if hy > 0 {
					return math.Inf(1)
				}
				return 0
			}
		}
		if ix < 0x3fefffff {
			if hy < 0 {
				return s * math.Inf(1)
			}
			return math.Copysign(0, s)
		}
		if ix > 0x3ff00000 {
			if hy > 0 {
				return s * math.Inf(1)
			}
			return math.Copysign(0, s)
		}
		t := ax - 1
		w := mul(mul(t, t), 0.5-mul(t, 0.3333333333333333333333-mul(t, 0.25)))
		u := mul(ivln2H, t)
		v := mul(t, ivln2L) - mul(w, ivln2)
		t1 = chop(u + v)
		t2 = v - (t1 - u)
	} else {
		n = 0
		if ix < 0x00100000 {
			ax = mul(ax, 9007199254740992)
			n -= 53
			ix = hi(ax)
		}
		n += (ix >> 20) - 0x3ff
		j := ix & 0xfffff
		ix = j | 0x3ff00000
		k := int32(0)
		if j > 0x3988e {
			if j < 0xbb67a {
				k = 1
			} else {
				n++
				ix -= 0x100000
			}
		}
		ax = setHi(ax, ix)
		u := ax - bp[k]
		v := 1 / (ax + bp[k])
		ss := mul(u, v)
		sH := chop(ss)
		tH := setHi(0, ((ix>>1)|0x20000000)+0x80000+(k<<18))
		tL := ax - (tH - bp[k])
		sL := mul(v, (u-mul(sH, tH))-mul(sH, tL))
		s2 := mul(ss, ss)
		r := mul(mul(s2, s2), l1+mul(s2, l2+mul(s2, l3+mul(s2, l4+mul(s2, l5+mul(s2, l6))))))
		r += mul(sL, sH+ss)
		s2 = mul(sH, sH)
		tH = chop(3 + s2 + r)
		tL = r - ((tH - 3) - s2)
		u = mul(sH, tH)
		v = mul(sL, tH) + mul(tL, ss)
		pH := chop(u + v)
		pL := v - (pH - u)
		zH := mul(cpH, pH)
		zL := mul(cpL, pH) + mul(pL, cp) + dpL[k]
		t := float64(n)
		t1 = chop(((zH + zL) + dpH[k]) + t)
		t2 = zL - (((t1 - t) - dpH[k]) - zH)
	}
	y1 := chop(y)
	pL := mul(y-y1, t1) + mul(y, t2)
	pH := mul(y1, t1)
	z := pL + pH
	j, i := hi(z), int32(low(z))
	if j >= 0x40900000 {
		if (j-0x40900000)|i != 0 || pL+ovt > z-pH {
			return s * math.Inf(1)
		}
	} else if j&0x7fffffff >= 0x4090cc00 {
		if (uint32(j)-0xc090cc00)|uint32(i) != 0 || pL <= z-pH {
			return math.Copysign(0, s)
		}
	}
	i = j & 0x7fffffff
	k := (i >> 20) - 0x3ff
	n = 0
	if i > 0x3fe00000 {
		n = j + (0x100000 >> uint(k+1))
		k = ((n & 0x7fffffff) >> 20) - 0x3ff
		t := setHi(0, n & ^(0xfffff>>uint(k)))
		n = ((n & 0xfffff) | 0x100000) >> uint(20-k)
		if j < 0 {
			n = -n
		}
		pH -= t
	}
	t := chop(pL + pH)
	u := mul(t, lg2H)
	v := mul(pL-(t-pH), lg2) + mul(t, lg2L)
	z = u + v
	w := v - (z - u)
	t = mul(z, z)
	t1 = z - mul(t, p1+mul(t, p2+mul(t, p3+mul(t, p4+mul(t, p5)))))
	r := mul(z, t1) / ((t1 - 2) - (w + mul(z, w)))
	z = 1 - (r - z)
	j = hi(z) + int32(uint32(n)<<20)
	if j>>20 <= 0 {
		z = math.Ldexp(z, int(n))
	} else {
		z = setHi(z, hi(z)+int32(uint32(n)<<20))
	}
	return mul(s, z)
}
