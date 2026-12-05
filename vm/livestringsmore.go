package vm

import (
	"fmt"
	"math"
	"unicode"
	"unicode/utf16"

	"golang.org/x/text/collate"
	"golang.org/x/text/language"
)

// Additional String.prototype methods. Every case in
// evidence/2026-10-17/strings-more/original/ (702 method cases plus
// fromCharCode) was observed identically in Node v24.21.0, goja and Frida QJS
// 17.23.2 before porting. Receiver handling is RequireObjectCoercible then
// ToString; arguments convert in specification order. Indices are UTF-16
// code units. Case mapping uses tables generated from V8/ICU
// (livecasemap_data.go) plus the Final_Sigma rule (livecaseprops_data.go).

func liveIsJSWhitespace(u uint16) bool {
	switch u {
	case 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF:
		return true
	}
	return u >= 0x2000 && u <= 0x200A
}

func liveIndexOfUnits(s, search []uint16, from int) int {
	for k := from; k+len(search) <= len(s); k++ {
		match := true
		for j := range search {
			if s[k+j] != search[j] {
				match = false
				break
			}
		}
		if match {
			return k
		}
	}
	return -1
}

func liveUnitsHavePrefix(s, prefix []uint16, at int) bool {
	if at < 0 || at+len(prefix) > len(s) {
		return false
	}
	for j := range prefix {
		if s[at+j] != prefix[j] {
			return false
		}
	}
	return true
}

func liveClamp(v, lo, hi float64) float64 { return math.Min(math.Max(v, lo), hi) }

// liveDecodeUnits splits UTF-16 into code points; lone surrogates stay as is.
func liveDecodeUnits(s []uint16) []rune {
	out := make([]rune, 0, len(s))
	for i := 0; i < len(s); i++ {
		u := s[i]
		if u >= 0xD800 && u <= 0xDBFF && i+1 < len(s) && s[i+1] >= 0xDC00 && s[i+1] <= 0xDFFF {
			out = append(out, rune(u-0xD800)<<10+rune(s[i+1]-0xDC00)+0x10000)
			i++
			continue
		}
		out = append(out, rune(u))
	}
	return out
}

func liveEncodeRunes(rs []rune) []uint16 {
	out := make([]uint16, 0, len(rs))
	for _, r := range rs {
		if r >= 0x10000 {
			r -= 0x10000
			out = append(out, uint16(0xD800+(r>>10)), uint16(0xDC00+(r&0x3FF)))
			continue
		}
		out = append(out, uint16(r))
	}
	return out
}

// liveFinalSigma reports whether the capital sigma at i is word final:
// preceded by a cased letter and not followed by one, skipping
// case-ignorable code points on both sides (Unicode 3.13 Final_Sigma).
func liveFinalSigma(rs []rune, i int) bool {
	before := false
	for j := i - 1; j >= 0; j-- {
		if unicode.Is(liveCaseIgnorableTable, rs[j]) {
			continue
		}
		before = unicode.Is(liveCasedTable, rs[j])
		break
	}
	if !before {
		return false
	}
	for j := i + 1; j < len(rs); j++ {
		if unicode.Is(liveCaseIgnorableTable, rs[j]) {
			continue
		}
		return !unicode.Is(liveCasedTable, rs[j])
	}
	return true
}

func liveCaseMap(s []uint16, upper bool) []uint16 {
	rs := liveDecodeUnits(s)
	out := make([]rune, 0, len(rs))
	for i, r := range rs {
		if !upper && r == 0x3A3 {
			if liveFinalSigma(rs, i) {
				out = append(out, 0x3C2)
			} else {
				out = append(out, 0x3C3)
			}
			continue
		}
		table := liveLowerMap
		if upper {
			table = liveUpperMap
		}
		if mapped, ok := table[r]; ok {
			out = append(out, []rune(mapped)...)
			continue
		}
		out = append(out, r)
	}
	return liveEncodeRunes(out)
}

func (r *LiveCoreRealm) toUint32(v LiveValue) (uint32, error) {
	n, err := r.Coercion.ToNumber(v)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0, err
	}
	n = math.Mod(math.Trunc(n), 4294967296)
	if n < 0 {
		n += 4294967296
	}
	return uint32(n), nil
}

func (r *LiveCoreRealm) installMoreStringMethods() error {
	str := func(u []uint16) LiveValue { return LivePrimitive(String(UTF16String(u))) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	argUnits := func(v LiveValue) ([]uint16, error) {
		s, err := r.Coercion.ToString(v)
		return UTF16Units(s), err
	}
	rejectRegExp := func(v LiveValue, name string) error {
		if v.Object == nil {
			return nil
		}
		matcher, err := v.Object.Get(LiveMatchKey())
		if err != nil {
			return err
		}
		if liveDefined(matcher) {
			if liveTruthy(matcher) {
				return r.Coercion.typeError("First argument to String.prototype." + name + " must not be a regular expression")
			}
			return nil
		}
		if _, ok := v.Object.(*LiveRegExp); ok {
			return r.Coercion.typeError("First argument to String.prototype." + name + " must not be a regular expression")
		}
		return nil
	}
	trim := func(name string, start, end bool) func(LiveValue, []LiveValue) (LiveValue, error) {
		return func(this LiveValue, _ []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, name)
			if err != nil {
				return LiveValue{}, err
			}
			lo, hi := 0, len(s)
			if start {
				for lo < hi && liveIsJSWhitespace(s[lo]) {
					lo++
				}
			}
			if end {
				for hi > lo && liveIsJSWhitespace(s[hi-1]) {
					hi--
				}
			}
			return str(s[lo:hi]), nil
		}
	}
	pad := func(name string, atStart bool) func(LiveValue, []LiveValue) (LiveValue, error) {
		return func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, name)
			if err != nil {
				return LiveValue{}, err
			}
			max, err := r.toLength(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			if max <= float64(len(s)) {
				return str(s), nil
			}
			fill := []uint16{' '}
			if f := liveArgument(args, 1); liveDefined(f) {
				if fill, err = argUnits(f); err != nil {
					return LiveValue{}, err
				}
			}
			if len(fill) == 0 {
				return str(s), nil
			}
			if max > 1<<29 {
				return LiveValue{}, r.Coercion.rangeError("Invalid string length")
			}
			need := int(max) - len(s)
			filler := make([]uint16, 0, need)
			for len(filler) < need {
				filler = append(filler, fill...)
			}
			filler = filler[:need]
			if atStart {
				return str(append(filler, s...)), nil
			}
			return str(append(append([]uint16{}, s...), filler...)), nil
		}
	}
	for _, m := range []struct {
		name   string
		length float64
		body   func(LiveValue, []LiveValue) (LiveValue, error)
	}{
		{"split", 2, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			if liveNullish(this) {
				return LiveValue{}, r.Coercion.typeError("String.prototype.split called on null or undefined")
			}
			separator, limit := liveArgument(args, 0), liveArgument(args, 1)
			if !liveNullish(separator) && separator.Object != nil {
				splitter, err := separator.Object.Get(LiveSplitKey())
				if err != nil {
					return LiveValue{}, err
				}
				if liveDefined(splitter) {
					return liveInvoke(splitter, separator, []LiveValue{this, limit})
				}
				if _, ok := separator.Object.(*LiveRegExp); ok {
					return LiveValue{}, fmt.Errorf("String.prototype.split with a RegExp separator requires a verified Go @@split implementation")
				}
			}
			s, err := argUnits(this)
			if err != nil {
				return LiveValue{}, err
			}
			lim := uint32(math.MaxUint32)
			if liveDefined(limit) {
				if lim, err = r.toUint32(limit); err != nil {
					return LiveValue{}, err
				}
			}
			sep, err := argUnits(separator)
			if err != nil {
				return LiveValue{}, err
			}
			parts := []LiveValue{}
			if lim == 0 {
				return r.newArray(parts)
			}
			if !liveDefined(separator) {
				return r.newArray([]LiveValue{str(s)})
			}
			if len(sep) == 0 {
				for i := 0; i < len(s) && uint32(i) < lim; i++ {
					parts = append(parts, str(s[i:i+1]))
				}
				return r.newArray(parts)
			}
			if len(s) == 0 {
				return r.newArray([]LiveValue{str(s)})
			}
			p := 0
			for q := liveIndexOfUnits(s, sep, 0); q >= 0; q = liveIndexOfUnits(s, sep, p) {
				parts = append(parts, str(s[p:q]))
				if uint32(len(parts)) == lim {
					return r.newArray(parts)
				}
				p = q + len(sep)
			}
			parts = append(parts, str(s[p:]))
			return r.newArray(parts)
		}},
		{"indexOf", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "indexOf")
			if err != nil {
				return LiveValue{}, err
			}
			search, err := argUnits(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			pos, err := r.toIntegerOrInfinity(liveArgument(args, 1))
			if err != nil {
				return LiveValue{}, err
			}
			return num(float64(liveIndexOfUnits(s, search, int(liveClamp(pos, 0, float64(len(s))))))), nil
		}},
		{"lastIndexOf", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "lastIndexOf")
			if err != nil {
				return LiveValue{}, err
			}
			search, err := argUnits(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			n, err := r.Coercion.ToNumber(liveArgument(args, 1))
			if err != nil {
				return LiveValue{}, err
			}
			pos := math.Inf(1)
			if !math.IsNaN(n) {
				pos = math.Trunc(n)
			}
			start := int(liveClamp(pos, 0, float64(len(s))))
			for k := min(start, len(s)-len(search)); k >= 0; k-- {
				if liveUnitsHavePrefix(s, search, k) {
					return num(float64(k)), nil
				}
			}
			return num(-1), nil
		}},
		{"includes", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "includes")
			if err != nil {
				return LiveValue{}, err
			}
			if err = rejectRegExp(liveArgument(args, 0), "includes"); err != nil {
				return LiveValue{}, err
			}
			search, err := argUnits(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			pos, err := r.toIntegerOrInfinity(liveArgument(args, 1))
			if err != nil {
				return LiveValue{}, err
			}
			return LivePrimitive(Bool(liveIndexOfUnits(s, search, int(liveClamp(pos, 0, float64(len(s))))) >= 0)), nil
		}},
		{"startsWith", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "startsWith")
			if err != nil {
				return LiveValue{}, err
			}
			if err = rejectRegExp(liveArgument(args, 0), "startsWith"); err != nil {
				return LiveValue{}, err
			}
			search, err := argUnits(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			pos, err := r.toIntegerOrInfinity(liveArgument(args, 1))
			if err != nil {
				return LiveValue{}, err
			}
			return LivePrimitive(Bool(liveUnitsHavePrefix(s, search, int(liveClamp(pos, 0, float64(len(s))))))), nil
		}},
		{"endsWith", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "endsWith")
			if err != nil {
				return LiveValue{}, err
			}
			if err = rejectRegExp(liveArgument(args, 0), "endsWith"); err != nil {
				return LiveValue{}, err
			}
			search, err := argUnits(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			end := float64(len(s))
			if e := liveArgument(args, 1); liveDefined(e) {
				if end, err = r.toIntegerOrInfinity(e); err != nil {
					return LiveValue{}, err
				}
			}
			stop := int(liveClamp(end, 0, float64(len(s))))
			return LivePrimitive(Bool(liveUnitsHavePrefix(s, search, stop-len(search)))), nil
		}},
		{"substring", 2, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "substring")
			if err != nil {
				return LiveValue{}, err
			}
			l := float64(len(s))
			start, err := r.toIntegerOrInfinity(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			end := l
			if e := liveArgument(args, 1); liveDefined(e) {
				if end, err = r.toIntegerOrInfinity(e); err != nil {
					return LiveValue{}, err
				}
			}
			a, b := liveClamp(start, 0, l), liveClamp(end, 0, l)
			return str(s[int(math.Min(a, b)):int(math.Max(a, b))]), nil
		}},
		{"substr", 2, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "substr")
			if err != nil {
				return LiveValue{}, err
			}
			size := float64(len(s))
			start, err := r.toIntegerOrInfinity(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			switch {
			case math.IsInf(start, -1):
				start = 0
			case start < 0:
				start = math.Max(size+start, 0)
			default:
				start = math.Min(start, size)
			}
			length := size
			if l := liveArgument(args, 1); liveDefined(l) {
				if length, err = r.toIntegerOrInfinity(l); err != nil {
					return LiveValue{}, err
				}
			}
			length = liveClamp(length, 0, size)
			end := math.Min(start+length, size)
			if start >= end {
				return str(nil), nil
			}
			return str(s[int(start):int(end)]), nil
		}},
		{"charAt", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "charAt")
			if err != nil {
				return LiveValue{}, err
			}
			pos, err := r.toIntegerOrInfinity(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			if pos < 0 || pos >= float64(len(s)) {
				return str(nil), nil
			}
			return str(s[int(pos) : int(pos)+1]), nil
		}},
		{"codePointAt", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "codePointAt")
			if err != nil {
				return LiveValue{}, err
			}
			pos, err := r.toIntegerOrInfinity(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			if pos < 0 || pos >= float64(len(s)) {
				return LivePrimitive(Undefined()), nil
			}
			i := int(pos)
			u := s[i]
			if u >= 0xD800 && u <= 0xDBFF && i+1 < len(s) && s[i+1] >= 0xDC00 && s[i+1] <= 0xDFFF {
				return num(float64((int(u)-0xD800)<<10 + int(s[i+1]) - 0xDC00 + 0x10000)), nil
			}
			return num(float64(u)), nil
		}},
		{"toLowerCase", 0, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "toLowerCase")
			if err != nil {
				return LiveValue{}, err
			}
			return str(liveCaseMap(s, false)), nil
		}},
		{"toUpperCase", 0, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "toUpperCase")
			if err != nil {
				return LiveValue{}, err
			}
			return str(liveCaseMap(s, true)), nil
		}},
		// Chrome compares with ICU collation; x/text/collate carries the same
		// CLDR root order (non-ignorable punctuation, accents and case as
		// tie-breakers), checked against Node/ICU 78 in the original fixture.
		{"localeCompare", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			s, err := r.thisStringUnits(this, "localeCompare")
			if err != nil {
				return LiveValue{}, err
			}
			that, err := argUnits(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			c := collate.New(language.English)
			return num(float64(c.CompareString(string(utf16.Decode(s)), string(utf16.Decode(that))))), nil
		}},
		{"trim", 0, trim("trim", true, true)},
		{"trimStart", 0, trim("trimStart", true, false)},
		{"trimEnd", 0, trim("trimEnd", false, true)},
		{"padStart", 1, pad("padStart", true)},
		{"padEnd", 1, pad("padEnd", false)},
	} {
		f, err := r.NativeFunction(m.name, m.length, false, m.body)
		if err != nil {
			return err
		}
		if err = r.define(r.StringPrototype, m.name, LiveValue{Object: f}); err != nil {
			return err
		}
	}
	return nil
}
