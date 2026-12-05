package vm

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

func (r *LiveCoreRealm) stringReplace(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if liveNullish(receiver) {
		return LiveValue{}, r.Coercion.typeError("replace receiver is nullish")
	}
	search, replacement := liveArgument(args, 0), liveArgument(args, 1)
	if !liveNullish(search) {
		method, err := r.GetProperty(search, LiveReplaceKey())
		if err != nil {
			return LiveValue{}, err
		}
		if !liveNullish(method) {
			if !liveIsCallable(method) {
				return LiveValue{}, r.Coercion.typeError("@@replace is not callable")
			}
			return liveInvoke(method, search, []LiveValue{receiver, replacement})
		}
	}
	text, err := r.Coercion.ToString(receiver)
	if err != nil {
		return LiveValue{}, err
	}
	find, err := r.Coercion.ToString(search)
	if err != nil {
		return LiveValue{}, err
	}
	functional := liveIsCallable(replacement)
	template := ""
	if !functional {
		template, err = r.Coercion.ToString(replacement)
		if err != nil {
			return LiveValue{}, err
		}
	}
	s, f := UTF16Units(text), UTF16Units(find)
	position := -1
	for i := 0; i+len(f) <= len(s); i++ {
		equal := true
		for j, u := range f {
			if s[i+j] != u {
				equal = false
				break
			}
		}
		if equal {
			position = i
			break
		}
	}
	if position < 0 {
		return LivePrimitive(String(text)), nil
	}
	var value string
	if functional {
		v, err := liveInvoke(replacement, LivePrimitive(Undefined()), []LiveValue{LivePrimitive(String(find)), LivePrimitive(Number(float64(position))), LivePrimitive(String(text))})
		if err != nil {
			return LiveValue{}, err
		}
		value, err = r.Coercion.ToString(v)
		if err != nil {
			return LiveValue{}, err
		}
	} else {
		value, err = r.getSubstitution(find, text, position, nil, LivePrimitive(Undefined()), template)
		if err != nil {
			return LiveValue{}, err
		}
	}
	result := append([]uint16{}, s[:position]...)
	result = append(result, UTF16Units(value)...)
	result = append(result, s[position+len(f):]...)
	return LivePrimitive(String(UTF16String(result))), nil
}

// stringReplaceAll is ES2026 22.1.3.20. A RegExp pattern must be global and
// delegates to @@replace; a string pattern replaces every non-overlapping
// match, advancing by max(1, len(search)) so an empty search hits every gap.
func (r *LiveCoreRealm) stringReplaceAll(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if liveNullish(receiver) {
		return LiveValue{}, r.Coercion.typeError("String.prototype.replaceAll called on null or undefined")
	}
	search, replacement := liveArgument(args, 0), liveArgument(args, 1)
	if !liveNullish(search) {
		if search.Object != nil {
			matcher, err := r.GetProperty(search, LiveMatchKey())
			if err != nil {
				return LiveValue{}, err
			}
			if liveTruthy(matcher) {
				flags, err := r.GetProperty(search, LivePrimitive(String("flags")))
				if err != nil {
					return LiveValue{}, err
				}
				if liveNullish(flags) {
					return LiveValue{}, r.Coercion.typeError("String.prototype.replaceAll called with a non-global RegExp argument")
				}
				text, err := r.Coercion.ToString(flags)
				if err != nil {
					return LiveValue{}, err
				}
				if !strings.Contains(text, "g") {
					return LiveValue{}, r.Coercion.typeError("String.prototype.replaceAll called with a non-global RegExp argument")
				}
			}
		}
		method, err := r.GetProperty(search, LiveReplaceKey())
		if err != nil {
			return LiveValue{}, err
		}
		if !liveNullish(method) {
			if !liveIsCallable(method) {
				return LiveValue{}, r.Coercion.typeError("@@replace is not callable")
			}
			return liveInvoke(method, search, []LiveValue{receiver, replacement})
		}
	}
	text, err := r.Coercion.ToString(receiver)
	if err != nil {
		return LiveValue{}, err
	}
	find, err := r.Coercion.ToString(search)
	if err != nil {
		return LiveValue{}, err
	}
	functional := liveIsCallable(replacement)
	template := ""
	if !functional {
		if template, err = r.Coercion.ToString(replacement); err != nil {
			return LiveValue{}, err
		}
	}
	s, f := UTF16Units(text), UTF16Units(find)
	advance := len(f)
	if advance < 1 {
		advance = 1
	}
	indexOf := func(from int) int {
		for i := from; i+len(f) <= len(s); i++ {
			equal := true
			for j, u := range f {
				if s[i+j] != u {
					equal = false
					break
				}
			}
			if equal {
				return i
			}
		}
		return -1
	}
	var positions []int
	for p := indexOf(0); p >= 0; p = indexOf(p + advance) {
		positions = append(positions, p)
	}
	end := 0
	var result []uint16
	for _, p := range positions {
		var value string
		if functional {
			v, err := liveInvoke(replacement, LivePrimitive(Undefined()), []LiveValue{LivePrimitive(String(find)), LivePrimitive(Number(float64(p))), LivePrimitive(String(text))})
			if err != nil {
				return LiveValue{}, err
			}
			if value, err = r.Coercion.ToString(v); err != nil {
				return LiveValue{}, err
			}
		} else if value, err = r.getSubstitution(find, text, p, nil, LivePrimitive(Undefined()), template); err != nil {
			return LiveValue{}, err
		}
		result = append(result, s[end:p]...)
		result = append(result, UTF16Units(value)...)
		end = p + len(f)
	}
	if end < len(s) {
		result = append(result, s[end:]...)
	}
	return LivePrimitive(String(UTF16String(result))), nil
}

// getSubstitution works in UTF-16 so an unmatched surrogate stays a code unit.
// Captures have already undergone the observable conversion step in @@replace.
func (r *LiveCoreRealm) getSubstitution(matched, text string, position int, captures []LiveValue, named LiveValue, template string) (string, error) {
	s, m, t := r.stringUnits(text), UTF16Units(matched), UTF16Units(template)
	tail := position + len(m)
	if tail > len(s) {
		tail = len(s)
	}
	out := []uint16{}
	for i := 0; i < len(t); i++ {
		if t[i] != '$' || i+1 == len(t) {
			out = append(out, t[i])
			continue
		}
		switch t[i+1] {
		case '$':
			out = append(out, '$')
			i++
		case '&':
			out = append(out, m...)
			i++
		case '`':
			out = append(out, s[:position]...)
			i++
		case '\'':
			out = append(out, s[tail:]...)
			i++
		case '<':
			end := i + 2
			for end < len(t) && t[end] != '>' {
				end++
			}
			if !liveDefined(named) || end == len(t) {
				out = append(out, '$')
				continue
			}
			v, err := named.Object.Get(LivePrimitive(String(UTF16String(t[i+2 : end]))))
			if err != nil {
				return "", err
			}
			if liveDefined(v) {
				str, err := r.Coercion.ToString(v)
				if err != nil {
					return "", err
				}
				out = append(out, UTF16Units(str)...)
			}
			i = end
		default:
			d := int(t[i+1] - '0')
			if t[i+1] < '0' || t[i+1] > '9' {
				out = append(out, '$')
				continue
			}
			width := 1
			if i+2 < len(t) && t[i+2] >= '0' && t[i+2] <= '9' {
				n := 10*d + int(t[i+2]-'0')
				if n > 0 && n <= len(captures) {
					d = n
					width = 2
				}
			}
			if d == 0 || d > len(captures) {
				out = append(out, '$')
				continue
			}
			v := captures[d-1]
			if liveDefined(v) {
				out = append(out, UTF16Units(v.Primitive.Str)...)
			}
			i += width
		}
	}
	return UTF16String(out), nil
}

func liveAdvanceStringIndex(units []uint16, index float64, unicode bool) float64 {
	if unicode && index+1 < float64(len(units)) {
		i := int(index)
		if units[i] >= 0xd800 && units[i] <= 0xdbff && units[i+1] >= 0xdc00 && units[i+1] <= 0xdfff {
			return index + 2
		}
	}
	return index + 1
}

func (r *LiveCoreRealm) regExpReplace(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if receiver.Object == nil {
		return LiveValue{}, r.Coercion.typeError("RegExp replace receiver is not object")
	}
	text, err := r.Coercion.ToString(liveArgument(args, 0))
	if err != nil {
		return LiveValue{}, err
	}
	replacement := liveArgument(args, 1)
	functional := liveIsCallable(replacement)
	template := ""
	if !functional {
		template, err = r.Coercion.ToString(replacement)
		if err != nil {
			return LiveValue{}, err
		}
	}
	v, err := receiver.Object.Get(LivePrimitive(String("flags")))
	if err != nil {
		return LiveValue{}, err
	}
	flags, err := r.Coercion.ToString(v)
	if err != nil {
		return LiveValue{}, err
	}
	global := strings.Contains(flags, "g")
	unicode := strings.ContainsAny(flags, "uv")
	key := LivePrimitive(String("lastIndex"))
	s := UTF16Units(text)
	if global {
		if err = r.strictSet(receiver.Object, key, LivePrimitive(Number(0))); err != nil {
			return LiveValue{}, err
		}
	}
	results := []LiveValue{}
	for {
		result, err := r.regExpExec(receiver, text)
		if err != nil {
			return LiveValue{}, err
		}
		if liveNullish(result) {
			break
		}
		results = append(results, result)
		if !global {
			break
		}
		v, err := result.Object.Get(LivePrimitive(String("0")))
		if err != nil {
			return LiveValue{}, err
		}
		match, err := r.Coercion.ToString(v)
		if err != nil {
			return LiveValue{}, err
		}
		if len(UTF16Units(match)) == 0 {
			v, err = receiver.Object.Get(key)
			if err != nil {
				return LiveValue{}, err
			}
			index, err := r.toLength(v)
			if err != nil {
				return LiveValue{}, err
			}
			if err = r.strictSet(receiver.Object, key, LivePrimitive(Number(liveAdvanceStringIndex(s, index, unicode)))); err != nil {
				return LiveValue{}, err
			}
		}
		if len(results) > liveArgumentLimit(r.ArgumentLimit) {
			return LiveValue{}, fmt.Errorf("RegExp replace exceeds configured result limit")
		}
	}
	out := []uint16{}
	next := 0
	for _, result := range results {
		length, err := r.lengthOf(result.Object)
		if err != nil {
			return LiveValue{}, err
		}
		n := math.Max(length-1, 0)
		if n > float64(liveArgumentLimit(r.ArgumentLimit)) {
			return LiveValue{}, fmt.Errorf("RegExp replace exceeds configured capture limit")
		}
		v, err := result.Object.Get(LivePrimitive(String("0")))
		if err != nil {
			return LiveValue{}, err
		}
		matched, err := r.Coercion.ToString(v)
		if err != nil {
			return LiveValue{}, err
		}
		v, err = result.Object.Get(LivePrimitive(String("index")))
		if err != nil {
			return LiveValue{}, err
		}
		p, err := r.Coercion.ToNumber(v)
		if err != nil {
			return LiveValue{}, err
		}
		if math.IsNaN(p) {
			p = 0
		}
		p = math.Min(math.Max(math.Trunc(p), 0), float64(len(s)))
		position := int(p)
		captures := []LiveValue{}
		for i := 1; i <= int(n); i++ {
			v, err := result.Object.Get(LivePrimitive(String(strconv.Itoa(i))))
			if err != nil {
				return LiveValue{}, err
			}
			if liveDefined(v) {
				str, err := r.Coercion.ToString(v)
				if err != nil {
					return LiveValue{}, err
				}
				v = LivePrimitive(String(str))
			}
			captures = append(captures, v)
		}
		named, err := result.Object.Get(LivePrimitive(String("groups")))
		if err != nil {
			return LiveValue{}, err
		}
		value := ""
		if functional {
			callargs := append([]LiveValue{LivePrimitive(String(matched))}, captures...)
			callargs = append(callargs, LivePrimitive(Number(p)), LivePrimitive(String(text)))
			if liveDefined(named) {
				callargs = append(callargs, named)
			}
			v, err := liveInvoke(replacement, LivePrimitive(Undefined()), callargs)
			if err != nil {
				return LiveValue{}, err
			}
			value, err = r.Coercion.ToString(v)
			if err != nil {
				return LiveValue{}, err
			}
		} else {
			if liveDefined(named) {
				named, err = r.ToObject(named)
				if err != nil {
					return LiveValue{}, err
				}
			}
			value, err = r.getSubstitution(matched, text, position, captures, named, template)
			if err != nil {
				return LiveValue{}, err
			}
		}
		if position >= next {
			out = append(out, s[next:position]...)
			out = append(out, UTF16Units(value)...)
			next = position + len(UTF16Units(matched))
		}
	}
	if next < len(s) {
		out = append(out, s[next:]...)
	}
	return LivePrimitive(String(UTF16String(out))), nil
}

// String.prototype.concat: nullish receiver check, receiver ToString, then each
// argument's ToString in order; the first throw stops later conversions.
// Observed identically in Node, goja and Frida QJS
// (evidence/2026-10-17/concat/original/).
func (r *LiveCoreRealm) stringConcat(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if liveNullish(receiver) {
		return LiveValue{}, r.Coercion.typeError("concat receiver is nullish")
	}
	text, err := r.Coercion.ToString(receiver)
	if err != nil {
		return LiveValue{}, err
	}
	var b strings.Builder
	b.WriteString(text)
	for _, arg := range args {
		s, err := r.Coercion.ToString(arg)
		if err != nil {
			return LiveValue{}, err
		}
		b.WriteString(s)
	}
	return LivePrimitive(String(b.String())), nil
}
