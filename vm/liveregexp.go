package vm

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/dlclark/regexp2/v2"
)

// LiveRegExp keeps the matcher and original UTF-16 pattern in internal slots.
// Mutable public properties, including exec, remain ordinary realm properties.
// regexp2 supplies a Go matcher, not a JavaScript executor. Unicode sets (v)
// remain an explicit unsupported boundary; finite probes are not conformance.
type LiveRegExp struct {
	*LiveOrdinaryObject
	pattern, flags string
	matcher        *regexp2.Regexp
}

func (r *LiveCoreRealm) isRegExp(value LiveValue) (bool, error) {
	if value.Object == nil {
		return false, nil
	}
	match, err := value.Object.Get(LiveMatchKey())
	if err != nil {
		return false, err
	}
	if liveDefined(match) {
		return liveTruthy(match), nil
	}
	_, ok := value.Object.(*LiveRegExp)
	return ok, nil
}

func (r *LiveCoreRealm) newRegExp(pattern, flags LiveValue) (LiveValue, error) {
	is, err := r.isRegExp(pattern)
	if err != nil {
		return LiveValue{}, err
	}
	return r.initializeRegExp(pattern, flags, is)
}

func (r *LiveCoreRealm) initializeRegExp(pattern, flags LiveValue, is bool) (LiveValue, error) {
	var err error
	if original, ok := pattern.Object.(*LiveRegExp); ok {
		pattern = LivePrimitive(String(original.pattern))
		if !liveDefined(flags) {
			flags = LivePrimitive(String(original.flags))
		}
	} else if is {
		original := pattern
		pattern, err = original.Object.Get(LivePrimitive(String("source")))
		if err != nil {
			return LiveValue{}, err
		}
		if !liveDefined(flags) {
			flags, err = original.Object.Get(LivePrimitive(String("flags")))
			if err != nil {
				return LiveValue{}, err
			}
		}
	}
	p, f := "", ""
	if liveDefined(pattern) {
		p, err = r.Coercion.ToString(pattern)
		if err != nil {
			return LiveValue{}, err
		}
	}
	if liveDefined(flags) {
		f, err = r.Coercion.ToString(flags)
		if err != nil {
			return LiveValue{}, err
		}
	}
	seen := map[rune]bool{}
	options := regexp2.ECMAScript
	for _, flag := range f {
		if !strings.ContainsRune("dgimsuvy", flag) || seen[flag] {
			return LiveValue{}, r.Coercion.syntaxError("invalid regular expression flags")
		}
		seen[flag] = true
		switch flag {
		case 'i':
			options |= regexp2.IgnoreCase
		case 'm':
			options |= regexp2.Multiline
		case 's':
			options |= regexp2.Singleline
		case 'u':
			options |= regexp2.Unicode
		}
	}
	if seen['u'] && seen['v'] {
		return LiveValue{}, r.Coercion.syntaxError("incompatible regular expression flags")
	}
	if seen['v'] {
		return LiveValue{}, fmt.Errorf("RegExp Unicode sets require a verified Go implementation")
	}
	f = ""
	for _, flag := range "dgimsuvy" {
		if seen[flag] {
			f += string(flag)
		}
	}
	// Go UTF-8 strings cannot directly represent lone surrogate pattern atoms.
	// Escape those atoms while preserving paired code points in Unicode mode.
	units := UTF16Units(p)
	var compiled strings.Builder
	for i := 0; i < len(units); i++ {
		u := units[i]
		if seen['u'] && u >= 0xd800 && u <= 0xdbff && i+1 < len(units) && units[i+1] >= 0xdc00 && units[i+1] <= 0xdfff {
			compiled.WriteRune(utf16.DecodeRune(rune(u), rune(units[i+1])))
			i++
		} else if u >= 0xd800 && u <= 0xdfff {
			fmt.Fprintf(&compiled, `\u%04x`, u)
		} else {
			compiled.WriteRune(rune(u))
		}
	}
	matcher, err := regexp2.Compile(compiled.String(), options, regexp2.OptionMaintainCaptureOrder())
	if err != nil {
		return LiveValue{}, r.Coercion.syntaxError("invalid regular expression: " + err.Error())
	}
	o, err := NewLiveOrdinaryObject(LiveValue{Object: r.RegExpPrototype}, r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	rx := &LiveRegExp{LiveOrdinaryObject: o, pattern: p, flags: f, matcher: matcher}
	o.identity = rx
	_, err = o.DefineOwnProperty(LivePrimitive(String("lastIndex")), LiveProperty{Value: LivePrimitive(Number(0)), Writable: true})
	return LiveValue{Object: rx}, err
}

func liveRegExpSource(pattern string) string {
	if pattern == "" {
		return "(?:)"
	}
	var result []uint16
	escaped, class := false, false
	for _, u := range UTF16Units(pattern) {
		if u == '\n' {
			result = append(result, '\\', 'n')
			escaped = false
			continue
		}
		if u == '\r' {
			result = append(result, '\\', 'r')
			escaped = false
			continue
		}
		if u == 0x2028 || u == 0x2029 {
			result = append(result, UTF16Units(fmt.Sprintf(`\u%04x`, u))...)
			escaped = false
			continue
		}
		if !escaped && u == '[' {
			class = true
		}
		if !escaped && u == ']' {
			class = false
		}
		if u == '/' && !escaped && !class {
			result = append(result, '\\')
		}
		result = append(result, u)
		if u == '\\' {
			escaped = !escaped
		} else {
			escaped = false
		}
	}
	return UTF16String(result)
}

func (r *LiveCoreRealm) installRegExp() error {
	var err error
	r.RegExpPrototype, err = NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	r.RegExp, err = r.NativeFunction("RegExp", 2, true, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		pattern, flags := liveArgument(args, 0), liveArgument(args, 1)
		is, err := r.isRegExp(pattern)
		if err != nil {
			return LiveValue{}, err
		}
		if is && !liveDefined(flags) {
			constructor, err := pattern.Object.Get(LivePrimitive(String("constructor")))
			if err != nil {
				return LiveValue{}, err
			}
			if constructor.Object == r.RegExp {
				return pattern, nil
			}
		}
		return r.initializeRegExp(pattern, flags, is)
	})
	if err != nil {
		return err
	}
	r.RegExp.construct = func(args []LiveValue) (LiveValue, error) {
		return r.newRegExp(liveArgument(args, 0), liveArgument(args, 1))
	}
	if _, err = r.RegExp.DefineOwnProperty(LivePrimitive(String("prototype")), LiveProperty{Value: LiveValue{Object: r.RegExpPrototype}}); err != nil {
		return err
	}
	if err = r.define(r.RegExpPrototype, "constructor", LiveValue{Object: r.RegExp}); err != nil {
		return err
	}
	if err = r.define(r.Global, "RegExp", LiveValue{Object: r.RegExp}); err != nil {
		return err
	}
	for _, spec := range []struct {
		name string
		flag byte
	}{{"source", 0}, {"hasIndices", 'd'}, {"global", 'g'}, {"ignoreCase", 'i'}, {"multiline", 'm'}, {"dotAll", 's'}, {"unicode", 'u'}, {"unicodeSets", 'v'}, {"sticky", 'y'}} {
		name, flag := spec.name, spec.flag
		getter, err := r.NativeFunction("get "+name, 0, false, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
			rx, ok := receiver.Object.(*LiveRegExp)
			if !ok {
				if receiver.Object == r.RegExpPrototype {
					if flag == 0 {
						return LivePrimitive(String("(?:)")), nil
					}
					return LivePrimitive(Undefined()), nil
				}
				return LiveValue{}, r.Coercion.typeError("incompatible RegExp getter receiver")
			}
			if flag == 0 {
				return LivePrimitive(String(liveRegExpSource(rx.pattern))), nil
			}
			return LivePrimitive(Bool(strings.ContainsRune(rx.flags, rune(flag)))), nil
		})
		if err != nil {
			return err
		}
		if _, err = r.RegExpPrototype.DefineOwnProperty(LivePrimitive(String(name)), LiveProperty{Accessor: true, Getter: LiveValue{Object: getter}, Configurable: true}); err != nil {
			return err
		}
	}
	flags, err := r.NativeFunction("get flags", 0, false, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
		if receiver.Object == nil {
			return LiveValue{}, r.Coercion.typeError("flags receiver is not object")
		}
		result := ""
		for _, spec := range []struct {
			name string
			flag string
		}{{"hasIndices", "d"}, {"global", "g"}, {"ignoreCase", "i"}, {"multiline", "m"}, {"dotAll", "s"}, {"unicode", "u"}, {"unicodeSets", "v"}, {"sticky", "y"}} {
			v, err := receiver.Object.Get(LivePrimitive(String(spec.name)))
			if err != nil {
				return LiveValue{}, err
			}
			if liveTruthy(v) {
				result += spec.flag
			}
		}
		return LivePrimitive(String(result)), nil
	})
	if err != nil {
		return err
	}
	if _, err = r.RegExpPrototype.DefineOwnProperty(LivePrimitive(String("flags")), LiveProperty{Accessor: true, Getter: LiveValue{Object: flags}, Configurable: true}); err != nil {
		return err
	}
	for _, spec := range []struct {
		name   string
		length float64
		body   func(LiveValue, []LiveValue) (LiveValue, error)
	}{
		{"exec", 1, func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
			rx, ok := receiver.Object.(*LiveRegExp)
			if !ok {
				return LiveValue{}, r.Coercion.typeError("incompatible RegExp.exec receiver")
			}
			text, err := r.Coercion.ToString(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			return r.regExpBuiltinExec(rx, text)
		}},
		{"test", 1, func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
			if receiver.Object == nil {
				return LiveValue{}, r.Coercion.typeError("RegExp.test receiver is not object")
			}
			text, err := r.Coercion.ToString(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			result, err := r.regExpExec(receiver, text)
			return LivePrimitive(Bool(!liveNullish(result))), err
		}},
	} {
		method, err := r.NativeFunction(spec.name, spec.length, false, spec.body)
		if err != nil {
			return err
		}
		if err = r.define(r.RegExpPrototype, spec.name, LiveValue{Object: method}); err != nil {
			return err
		}
	}
	replace, err := r.NativeFunction("[Symbol.replace]", 2, false, r.regExpReplace)
	if err != nil {
		return err
	}
	if _, err = r.RegExpPrototype.DefineOwnProperty(LiveReplaceKey(), LiveProperty{Value: LiveValue{Object: replace}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	stringReplace, err := r.NativeFunction("replace", 2, false, r.stringReplace)
	if err != nil {
		return err
	}
	if err = r.define(r.StringPrototype, "replace", LiveValue{Object: stringReplace}); err != nil {
		return err
	}
	stringReplaceAll, err := r.NativeFunction("replaceAll", 2, false, r.stringReplaceAll)
	if err != nil {
		return err
	}
	if err = r.define(r.StringPrototype, "replaceAll", LiveValue{Object: stringReplaceAll}); err != nil {
		return err
	}
	concat, err := r.NativeFunction("concat", 1, false, r.stringConcat)
	if err != nil {
		return err
	}
	return r.define(r.StringPrototype, "concat", LiveValue{Object: concat})
}

func (r *LiveCoreRealm) regExpExec(receiver LiveValue, text string) (LiveValue, error) {
	exec, err := receiver.Object.Get(LivePrimitive(String("exec")))
	if err != nil {
		return LiveValue{}, err
	}
	if liveIsCallable(exec) {
		result, err := liveInvoke(exec, receiver, []LiveValue{LivePrimitive(String(text))})
		if err != nil {
			return LiveValue{}, err
		}
		if result.Object == nil && (result.Symbol != nil || result.Primitive.Kind != KindNull) {
			return LiveValue{}, r.Coercion.typeError("RegExp exec result is neither object nor null")
		}
		return result, nil
	}
	rx, ok := receiver.Object.(*LiveRegExp)
	if !ok {
		return LiveValue{}, r.Coercion.typeError("incompatible RegExp exec receiver")
	}
	return r.regExpBuiltinExec(rx, text)
}

func (r *LiveCoreRealm) toLength(value LiveValue) (float64, error) {
	n, err := r.Coercion.ToNumber(value)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(n) || n <= 0 {
		return 0, nil
	}
	return math.Min(math.Trunc(n), 9007199254740991), nil
}

func (r *LiveCoreRealm) arrayValues(values []LiveValue) (LiveValue, error) {
	a, err := r.newArray(nil)
	if err != nil {
		return LiveValue{}, err
	}
	for i, v := range values {
		if err = r.createDataProperty(a.Object, LivePrimitive(String(strconv.Itoa(i))), v); err != nil {
			return LiveValue{}, err
		}
	}
	return a, nil
}

// liveRegExpInput is an exec subject decoded for the matcher: its UTF-16
// units, the runes the matcher sees (surrogate pairs joined under u), and each
// rune's unit offset plus a final len(units). Decoding the whole subject on
// every exec made a global-regexp loop over a long text quadratic: one
// session path ran it over the 575 KB inline sso challenge for 872 MB of
// garbage in a single VM run (2026-10-29). The slices are never written
// after decoding, so a cached entry can be shared by later execs.
type liveRegExpInput struct {
	text    string
	unicode bool
	units   []uint16
	runes   []rune
	offsets []int
}

func (r *LiveCoreRealm) regExpInput(text string, unicode bool) *liveRegExpInput {
	for _, c := range r.regExpInputs {
		if c != nil && c.unicode == unicode && c.text == text {
			return c
		}
	}
	units := r.stringUnits(text)
	c := &liveRegExpInput{text: text, unicode: unicode, units: units,
		runes: make([]rune, 0, len(units)), offsets: make([]int, 0, len(units)+1)}
	for i := 0; i < len(units); i++ {
		c.offsets = append(c.offsets, i)
		u := units[i]
		if unicode && u >= 0xd800 && u <= 0xdbff && i+1 < len(units) && units[i+1] >= 0xdc00 && units[i+1] <= 0xdfff {
			c.runes = append(c.runes, utf16.DecodeRune(rune(u), rune(units[i+1])))
			i++
		} else {
			c.runes = append(c.runes, rune(u))
		}
	}
	c.offsets = append(c.offsets, len(units))
	r.regExpInputs[r.regExpNext] = c
	r.regExpNext = (r.regExpNext + 1) % len(r.regExpInputs)
	return c
}

func (r *LiveCoreRealm) regExpBuiltinExec(rx *LiveRegExp, text string) (LiveValue, error) {
	key := LivePrimitive(String("lastIndex"))
	v, err := rx.Get(key)
	if err != nil {
		return LiveValue{}, err
	}
	index, err := r.toLength(v)
	if err != nil {
		return LiveValue{}, err
	}
	global, sticky, unicode := strings.Contains(rx.flags, "g"), strings.Contains(rx.flags, "y"), strings.Contains(rx.flags, "u")
	if !global && !sticky {
		index = 0
	}
	input := r.regExpInput(text, unicode)
	units, runes, offsets := input.units, input.runes, input.offsets
	if index > float64(len(units)) {
		if err = r.strictSet(rx, key, LivePrimitive(Number(0))); err != nil {
			return LiveValue{}, err
		}
		return LivePrimitive(Null()), nil
	}
	// start = the last rune whose unit offset is <= index (offsets ascend
	// strictly from 0), which the old linear walk found one step at a time.
	start := sort.SearchInts(offsets, int(index)+1) - 1
	match, err := rx.matcher.FindRunesMatchStartingAt(runes, start)
	if err != nil {
		return LiveValue{}, fmt.Errorf("Go RegExp matcher: %w", err)
	}
	if match == nil || sticky && match.RuneIndex != start {
		if global || sticky {
			if err = r.strictSet(rx, key, LivePrimitive(Number(0))); err != nil {
				return LiveValue{}, err
			}
		}
		return LivePrimitive(Null()), nil
	}
	end := offsets[match.RuneIndex+match.RuneLength]
	if global || sticky {
		if err = r.strictSet(rx, key, LivePrimitive(Number(float64(end)))); err != nil {
			return LiveValue{}, err
		}
	}
	values, indices := []LiveValue{}, []LiveValue{}
	named, namedIndices := LivePrimitive(Undefined()), LivePrimitive(Undefined())
	for i, g := range match.Groups() {
		value, pair := LivePrimitive(Undefined()), LivePrimitive(Undefined())
		if len(g.Captures) > 0 {
			a, b := offsets[g.RuneIndex], offsets[g.RuneIndex+g.RuneLength]
			value = LivePrimitive(String(UTF16String(units[a:b])))
			if strings.Contains(rx.flags, "d") {
				pair, err = r.arrayValues([]LiveValue{LivePrimitive(Number(float64(a))), LivePrimitive(Number(float64(b)))})
				if err != nil {
					return LiveValue{}, err
				}
			}
		}
		values = append(values, value)
		indices = append(indices, pair)
		if _, numeric := strconv.Atoi(g.Name); i > 0 && g.Name != "" && numeric != nil {
			if named.Object == nil {
				o, e := NewLiveOrdinaryObject(LivePrimitive(Null()), r.Coercion)
				if e != nil {
					return LiveValue{}, e
				}
				named = LiveValue{Object: o}
				o, e = NewLiveOrdinaryObject(LivePrimitive(Null()), r.Coercion)
				if e != nil {
					return LiveValue{}, e
				}
				namedIndices = LiveValue{Object: o}
			}
			if err = r.createDataProperty(named.Object, LivePrimitive(String(g.Name)), value); err != nil {
				return LiveValue{}, err
			}
			if err = r.createDataProperty(namedIndices.Object, LivePrimitive(String(g.Name)), pair); err != nil {
				return LiveValue{}, err
			}
		}
	}
	array, err := r.arrayValues(values)
	if err != nil {
		return LiveValue{}, err
	}
	for _, p := range []struct {
		key   string
		value LiveValue
	}{{"index", LivePrimitive(Number(float64(offsets[match.RuneIndex])))}, {"input", LivePrimitive(String(text))}, {"groups", named}} {
		if err = r.createDataProperty(array.Object, LivePrimitive(String(p.key)), p.value); err != nil {
			return LiveValue{}, err
		}
	}
	if strings.Contains(rx.flags, "d") {
		list, err := r.arrayValues(indices)
		if err != nil {
			return LiveValue{}, err
		}
		if err = r.createDataProperty(list.Object, LivePrimitive(String("groups")), namedIndices); err != nil {
			return LiveValue{}, err
		}
		if err = r.createDataProperty(array.Object, LivePrimitive(String("indices")), list); err != nil {
			return LiveValue{}, err
		}
	}
	return array, nil
}
