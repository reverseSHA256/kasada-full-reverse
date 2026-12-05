package vm

import "math"

// String.prototype.charCodeAt/at/slice, observed identically in Node, goja and
// Frida QJS (evidence/2026-10-17/strings/original/): RequireObjectCoercible and
// ToString on the receiver first, then ToIntegerOrInfinity on each argument in
// order; UTF-16 code-unit indices.
func (r *LiveCoreRealm) toIntegerOrInfinity(v LiveValue) (float64, error) {
	n, err := r.Coercion.ToNumber(v)
	if err != nil || math.IsNaN(n) {
		return 0, err
	}
	if math.IsInf(n, 0) {
		return n, nil
	}
	return math.Trunc(n) + 0, nil
}

func (r *LiveCoreRealm) thisStringUnits(receiver LiveValue, name string) ([]uint16, error) {
	if liveNullish(receiver) {
		return nil, r.Coercion.typeError("String.prototype." + name + " called on null or undefined")
	}
	s, err := r.Coercion.ToString(receiver)
	return r.stringUnits(s), err
}

// liveUnitsCacheMin is the byte length from which stringUnits caches.
const liveUnitsCacheMin = 512

type liveUnitsEntry struct {
	text  string
	units []uint16
}

// stringUnits is UTF16Units for callers that only READ the result. A string
// method, a primitive .length/[i] and a replacement each decoded the whole
// receiver per call, so a program walking a long string (the 575 KB inline
// sso challenge) re-decoded it hundreds of times: ~350 MB a run (2026-10-29).
// The returned slice is shared and its capacity clipped to its length, so a
// caller that appends gets a copy rather than writing into the cache.
func (r *LiveCoreRealm) stringUnits(s string) []uint16 {
	if len(s) < liveUnitsCacheMin {
		return UTF16Units(s)
	}
	for i := range r.unitsCache {
		if e := &r.unitsCache[i]; e.units != nil && e.text == s {
			return e.units
		}
	}
	u := UTF16Units(s)
	u = u[:len(u):len(u)]
	r.unitsCache[r.unitsNext] = liveUnitsEntry{text: s, units: u}
	r.unitsNext = (r.unitsNext + 1) % len(r.unitsCache)
	return u
}

func (r *LiveCoreRealm) installStringMethods() error {
	units := func(u []uint16) LiveValue { return LivePrimitive(String(UTF16String(u))) }
	for _, m := range []struct {
		name   string
		length float64
		body   func(LiveValue, []LiveValue) (LiveValue, error)
	}{
		{"charCodeAt", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "charCodeAt")
			if err != nil {
				return LiveValue{}, err
			}
			p, err := r.toIntegerOrInfinity(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			if p < 0 || p >= float64(len(s)) {
				return LivePrimitive(Number(liveCanonicalNaN())), nil
			}
			return LivePrimitive(Number(float64(s[int(p)]))), nil
		}},
		{"at", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "at")
			if err != nil {
				return LiveValue{}, err
			}
			k, err := r.toIntegerOrInfinity(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			if k < 0 {
				k += float64(len(s))
			}
			if k < 0 || k >= float64(len(s)) {
				return LivePrimitive(Undefined()), nil
			}
			return units(s[int(k) : int(k)+1]), nil
		}},
		{"repeat", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "repeat")
			if err != nil {
				return LiveValue{}, err
			}
			n, err := r.toIntegerOrInfinity(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			if n < 0 || math.IsInf(n, 1) {
				return LiveValue{}, r.Coercion.rangeError("Invalid count value: " + toString(Number(n)))
			}
			if n == 0 || len(s) == 0 {
				return LivePrimitive(String("")), nil
			}
			// V8's maximum string length (Node v24): 2^29 - 24 code units.
			if float64(len(s))*n > 536870888 {
				return LiveValue{}, r.Coercion.rangeError("Invalid string length")
			}
			out := make([]uint16, 0, len(s)*int(n))
			for i := 0; i < int(n); i++ {
				out = append(out, s...)
			}
			return units(out), nil
		}},
		{"slice", 2, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "slice")
			if err != nil {
				return LiveValue{}, err
			}
			l := float64(len(s))
			from, err := r.relativeIndex(liveArgument(args, 0), l)
			if err != nil {
				return LiveValue{}, err
			}
			to := l
			if end := liveArgument(args, 1); liveDefined(end) {
				if to, err = r.relativeIndex(end, l); err != nil {
					return LiveValue{}, err
				}
			}
			if from >= to {
				return LivePrimitive(String("")), nil
			}
			return units(s[int(from):int(to)]), nil
		}},
	} {
		f, err := r.NativeFunction(m.name, m.length, false, m.body)
		if err != nil {
			return err
		}
		if err = r.define(r.StringPrototype, m.name, LiveValue{Object: f}); err != nil {
			return err
		}
	}
	return r.installMoreStringMethods()
}
