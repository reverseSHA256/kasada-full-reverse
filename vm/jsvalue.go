package vm

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

// Value is a JavaScript primitive. Str stores UTF-8/WTF-8 (see UTF16String).
// EvalPure models only the primitive paths
// of the handlers; objects, getters and calls are never evaluated in Go.
// Kind and Bool share the first word: Value is 32 bytes, not 40. It is
// embedded in every LiveValue, property slot and register.
type Value struct {
	Kind Kind
	Bool bool
	Num  float64
	Str  string
}

type Kind uint8

const (
	KindUndefined Kind = iota
	KindNull
	KindBoolean
	KindNumber
	KindString
)

func Undefined() Value       { return Value{Kind: KindUndefined} }
func Null() Value            { return Value{Kind: KindNull} }
func Bool(b bool) Value      { return Value{Kind: KindBoolean, Bool: b} }
func Number(f float64) Value { return Value{Kind: KindNumber, Num: f} }

// String normalizes s to WTF-8. Valid UTF-8 (no encoded surrogates) is already
// normal, so it skips the UTF-16 round trip; this is the hottest VM allocator.
func String(s string) Value {
	if utf8.ValidString(s) {
		return Value{Kind: KindString, Str: s}
	}
	return Value{Kind: KindString, Str: UTF16String(UTF16Units(s))}
}
func (v Value) String() string { return v.Source() }

// Source renders v as a JavaScript expression.
func (v Value) Source() string {
	switch v.Kind {
	case KindNull:
		return "null"
	case KindBoolean:
		return strconv.FormatBool(v.Bool)
	case KindNumber:
		if v.Num == 0 && math.Signbit(v.Num) {
			return "-0"
		}
		return FormatNumber(v.Num)
	case KindString:
		return quoteUTF16(v.Str)
	}
	return "undefined"
}

// pureBinary maps handlers whose body is `a(n, x OP y)` on two operands read
// in order. Observed in Frida: every reader order matches the decoder.
var pureBinary = map[int]string{2: "/", 3: "^", 7: "!=", 9: "|", 12: "<", 13: ">", 15: "<", 17: "/", 21: "-", 22: "*", 23: "!==", 24: "!==", 25: "%", 26: "^", 27: "+", 30: "===", 31: "!=", 32: "&", 33: "*", 38: "|", 40: "|", 41: "+", 43: "+", 44: ">=", 47: ">>>", 50: "%", 53: "<<", 57: ">", 58: "+", 60: "/", 61: "-", 63: "-", 64: "==", 73: "===", 75: "<<", 76: "&", 77: ">=", 78: "<=", 79: "==", 82: "!==", 84: "==="}

var pureUnary = map[int]string{16: "typeof", 35: "~", 48: "!", 54: "+"}

// EvalPure applies a primitive-only handler to operands in read order.
func EvalPure(opcode int, args []Value) (Value, bool) {
	if op, ok := pureUnary[opcode]; ok && len(args) == 1 {
		x := args[0]
		switch op {
		case "typeof":
			return String(typeOf(x)), true
		case "~":
			return Number(float64(^toInt32(toNumber(x)))), true
		case "!":
			return Bool(!toBoolean(x)), true
		case "+":
			return Number(toNumber(x)), true
		}
	}
	op, ok := pureBinary[opcode]
	if !ok || len(args) != 2 {
		return Value{}, false
	}
	return binary(op, args[0], args[1]), true
}

func binary(op string, a, b Value) Value {
	switch op {
	case "+":
		if a.Kind == KindString || b.Kind == KindString {
			return String(toString(a) + toString(b))
		}
		return Number(toNumber(a) + toNumber(b))
	case "-":
		return Number(toNumber(a) - toNumber(b))
	case "*":
		return Number(toNumber(a) * toNumber(b))
	case "/":
		return Number(toNumber(a) / toNumber(b))
	case "%":
		return Number(math.Mod(toNumber(a), toNumber(b)))
	case "|":
		return Number(float64(toInt32(toNumber(a)) | toInt32(toNumber(b))))
	case "&":
		return Number(float64(toInt32(toNumber(a)) & toInt32(toNumber(b))))
	case "^":
		return Number(float64(toInt32(toNumber(a)) ^ toInt32(toNumber(b))))
	case "<<":
		return Number(float64(toInt32(toNumber(a)) << (toUint32(toNumber(b)) & 31)))
	case ">>>":
		return Number(float64(toUint32(toNumber(a)) >> (toUint32(toNumber(b)) & 31)))
	case ">>":
		return Number(float64(toInt32(toNumber(a)) >> (toUint32(toNumber(b)) & 31)))
	case "<":
		r, def := lessThan(a, b)
		return Bool(def && r)
	case ">":
		r, def := lessThan(b, a)
		return Bool(def && r)
	case "<=":
		r, def := lessThan(b, a)
		return Bool(def && !r)
	case ">=":
		r, def := lessThan(a, b)
		return Bool(def && !r)
	case "==":
		return Bool(looseEqual(a, b))
	case "!=":
		return Bool(!looseEqual(a, b))
	case "===":
		return Bool(strictEqual(a, b))
	case "!==":
		return Bool(!strictEqual(a, b))
	}
	panic("unknown operator " + op)
}

// lessThan is IsLessThan(x, y, true) for primitives; def is false when the
// result is undefined (a NaN operand).
func lessThan(x, y Value) (result, def bool) {
	if x.Kind == KindString && y.Kind == KindString {
		a, b := UTF16Units(x.Str), UTF16Units(y.Str)
		for i := 0; i < len(a) && i < len(b); i++ {
			if a[i] != b[i] {
				return a[i] < b[i], true
			}
		}
		return len(a) < len(b), true
	}
	nx, ny := toNumber(x), toNumber(y)
	if math.IsNaN(nx) || math.IsNaN(ny) {
		return false, false
	}
	return nx < ny, true
}

func strictEqual(a, b Value) bool {
	if a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case KindNumber:
		return a.Num == b.Num
	case KindString:
		return UTF16String(UTF16Units(a.Str)) == UTF16String(UTF16Units(b.Str))
	case KindBoolean:
		return a.Bool == b.Bool
	}
	return true
}

func looseEqual(a, b Value) bool {
	if a.Kind == b.Kind {
		return strictEqual(a, b)
	}
	nullish := func(v Value) bool { return v.Kind == KindNull || v.Kind == KindUndefined }
	if nullish(a) || nullish(b) {
		return nullish(a) && nullish(b)
	}
	if a.Kind == KindBoolean {
		return looseEqual(Number(toNumber(a)), b)
	}
	if b.Kind == KindBoolean {
		return looseEqual(a, Number(toNumber(b)))
	}
	return toNumber(a) == toNumber(b) // number vs string
}

// SameValue is Object.is.
func SameValue(a, b Value) bool {
	if a.Kind == KindNumber && b.Kind == KindNumber {
		if math.IsNaN(a.Num) || math.IsNaN(b.Num) {
			return math.IsNaN(a.Num) && math.IsNaN(b.Num)
		}
		return a.Num == b.Num && math.Signbit(a.Num) == math.Signbit(b.Num)
	}
	return strictEqual(a, b)
}

func typeOf(v Value) string {
	switch v.Kind {
	case KindNull:
		return "object"
	case KindBoolean:
		return "boolean"
	case KindNumber:
		return "number"
	case KindString:
		return "string"
	}
	return "undefined"
}

func toBoolean(v Value) bool {
	switch v.Kind {
	case KindBoolean:
		return v.Bool
	case KindNumber:
		return v.Num != 0 && !math.IsNaN(v.Num)
	case KindString:
		return v.Str != ""
	}
	return false
}

func toString(v Value) string {
	switch v.Kind {
	case KindString:
		return v.Str
	case KindNumber:
		return FormatNumber(v.Num)
	}
	return v.Source()
}

func toNumber(v Value) float64 {
	switch v.Kind {
	case KindNull:
		return 0
	case KindBoolean:
		if v.Bool {
			return 1
		}
		return 0
	case KindNumber:
		return v.Num
	case KindString:
		return stringToNumber(v.Str)
	}
	return liveCanonicalNaN()
}

var decimalLiteral = regexp.MustCompile(`^[+-]?(Infinity|([0-9]+\.?[0-9]*|\.[0-9]+)([eE][+-]?[0-9]+)?)$`)

// isDecimalLiteral is decimalLiteral.MatchString without the regexp machine
// (a hot path: ToNumber of strings). TestIsDecimalLiteralMatchesRegexp pins it.
func isDecimalLiteral(s string) bool {
	i := 0
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		i++
	}
	if s[i:] == "Infinity" {
		return true
	}
	digits := func() int {
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		return i - start
	}
	whole := digits()
	fraction := 0
	if i < len(s) && s[i] == '.' {
		i++
		fraction = digits()
	}
	if whole == 0 && fraction == 0 {
		return false
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if digits() == 0 {
			return false
		}
	}
	return i == len(s)
}

func isJSSpace(r rune) bool {
	return r == '\t' || r == '\v' || r == '\f' || r == ' ' || r == '\u00a0' || r == '\ufeff' ||
		r == '\n' || r == '\r' || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Zs, r)
}

// stringToNumber implements StringToNumber (ECMA-262 7.1.4.1.1).
func stringToNumber(s string) float64 {
	s = strings.TrimFunc(s, isJSSpace)
	if s == "" {
		return 0
	}
	// Plain digit runs (property keys, counters) are most calls: exact below 2^53.
	if len(s) <= 15 && s[0] >= '0' && s[0] <= '9' {
		v, plain := 0.0, true
		for i := 0; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				plain = false
				break
			}
			v = v*10 + float64(s[i]-'0')
		}
		if plain {
			return v
		}
	}
	if len(s) > 2 && s[0] == '0' {
		base := 0
		switch s[1] {
		case 'x', 'X':
			base = 16
		case 'o', 'O':
			base = 8
		case 'b', 'B':
			base = 2
		}
		if base != 0 {
			v := 0.0
			for _, c := range s[2:] {
				d, err := strconv.ParseUint(string(c), base, 8)
				if err != nil {
					return liveCanonicalNaN()
				}
				v = v*float64(base) + float64(d)
			}
			return v
		}
	}
	if !isDecimalLiteral(s) {
		return liveCanonicalNaN()
	}
	switch strings.TrimLeft(s, "+-") {
	case "Infinity":
		if s[0] == '-' {
			return math.Inf(-1)
		}
		return math.Inf(1)
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil && !math.IsInf(f, 0) && f != 0 {
		return liveCanonicalNaN()
	}
	return f
}

func toUint32(f float64) uint32 {
	// |f| < 2^63: truncate toward zero, then wrap modulo 2^32 — the same
	// result as the Mod path below without math.Mod (NaN and infinities fail
	// both comparisons and take that path).
	if f > -9.2e18 && f < 9.2e18 {
		return uint32(int64(f))
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0
	}
	m := math.Mod(math.Trunc(f), 4294967296)
	if m < 0 {
		m += 4294967296
	}
	return uint32(m)
}

func toInt32(f float64) int32 { return int32(toUint32(f)) }

// FormatNumber is Number::toString(10) (ECMA-262 6.1.6.1.20).
func FormatNumber(f float64) string {
	// Integers below 2^53 print as their exact digits; small ones come from a
	// table. Property keys and dispatch slots are almost all of this kind.
	if f > 0 && f < 1<<53 && f == math.Trunc(f) {
		if f < float64(len(smallIntStrings)) {
			return smallIntStrings[int(f)]
		}
		// Larger ones (scope slot numbers run to several thousand and are
		// asked for ~200k times a solve) are formatted once and kept.
		if f < liveIntStringCacheSize {
			slot := &liveIntStringCache[int(f)]
			if cached := slot.Load(); cached != nil {
				return *cached
			}
			text := strconv.FormatInt(int64(f), 10)
			slot.Store(&text)
			return text
		}
		return strconv.FormatInt(int64(f), 10)
	}
	switch {
	case math.IsNaN(f):
		return "NaN"
	case f == 0:
		return "0"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case f < 0:
		return "-" + FormatNumber(-f)
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // d.ddde±XX, shortest round-trip
	mant, exp, _ := strings.Cut(e, "e")
	digits := strings.Replace(mant, ".", "", 1)
	x, _ := strconv.Atoi(exp)
	k, n := len(digits), x+1
	switch {
	case k <= n && n <= 21:
		return digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return "0." + strings.Repeat("0", -n) + digits
	}
	sign := "+"
	if n-1 < 0 {
		sign = "-"
	}
	out := digits[:1]
	if k > 1 {
		out += "." + digits[1:]
	}
	return out + "e" + sign + strconv.Itoa(int(math.Abs(float64(n-1))))
}

// PureOpcodes lists the handlers EvalPure models, in opcode order.
func PureOpcodes() []int {
	var out []int
	for op := range 87 {
		_, b := pureBinary[op]
		_, u := pureUnary[op]
		if b || u {
			out = append(out, op)
		}
	}
	return out
}

// OperandValue returns the JavaScript value of a decoded literal operand
// (false for registers). Doubles are re-read from their words so NaN and
// Infinity, which Operand.Value omits for JSON, keep their value.
func (i *Image) OperandValue(op Operand) (Value, bool) {
	switch op.Kind {
	case "integer":
		return Number(float64(op.Value.(int64))), true
	case "number":
		bits := uint64(uint32(i.Program.Ints[op.PC+1]))<<32 | uint64(uint32(i.Program.Ints[op.PC+2]))
		return Number(math.Float64frombits(bits)), true
	case "string":
		return String(op.Value.(string)), true
	case "boolean":
		return Bool(op.Value.(bool)), true
	case "null":
		return Null(), true
	case "undefined":
		return Undefined(), true
	}
	return Value{}, false
}

// ToInt32 and ToUint32 expose the ECMAScript integer coercions. Go's own
// float64->int32 conversion is undefined outside the int32 range, so reference
// tooling that mirrors JavaScript arithmetic must use these.
func ToInt32(f float64) int32   { return toInt32(f) }
func ToUint32(f float64) uint32 { return toUint32(f) }

// liveCanonicalNaN is V8's NaN: the quiet NaN with a zero payload. Go's
// math.NaN() carries payload bit 1 and goja produces other payloads again, and
// the live program's trace compares produced values bit for bit, so every NaN
// the realm produces uses this one. Fixtures that only labelled NaN as "NaN"
// never caught the difference; the 904 program's trace did.
func liveCanonicalNaN() float64 { return math.Float64frombits(0x7ff8000000000000) }

// liveIntStringCache holds the decimal text of integers below its size, filled
// on first use. Atomic so concurrent realms (tests, the load mode) are safe.
const liveIntStringCacheSize = 1 << 16

var liveIntStringCache [liveIntStringCacheSize]atomic.Pointer[string]

var smallIntStrings = func() []string {
	out := make([]string, 4096)
	for i := range out {
		out[i] = strconv.Itoa(i)
	}
	return out
}()
