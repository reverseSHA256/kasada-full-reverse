package vm

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
)

// compileDynamicFunction recognizes the exact compiler input observed at the
// original bootstrap's Function.apply boundary. It is not a JavaScript parser
// or executor. Unrecognized body/parameter text remains an explicit Go error,
// after the ordered argument conversions performed by Function.
// liveSrcdocSetterBody is the exact body text the SDK compiles with
// Function("e","v",body) on the fingerprint path.
const liveSrcdocSetterBody = "e.srcdoc = v;"

// liveClassExtendsBody matches the anti-tamper family compiled with
// Function(body), e.g. "class kekko extends Function.toString {}" and
// "class kek extends JSON.stringify {}": a global, then one property.
var liveClassExtendsBody = regexp.MustCompile(`^class ([A-Za-z_$][A-Za-z0-9_$]*) extends ([A-Za-z_$][A-Za-z0-9_$]*)((?:\.[A-Za-z_$][A-Za-z0-9_$]*)+) \{\}$`)

// livePermissionsStackBody is the exact stack-probe body compiled with Function(body).
const livePermissionsStackBody = "navigator.permissions.query().catch(e => e.stack);"

type liveCipherFactoryProfile struct {
	body        string
	names       [8]string
	exportNames [3]string
}

// The cipher body is emitted by the served bytecode, so local identifiers may
// rotate with a delivery even though the algorithm does not. Keep the dynamic
// compiler closed over exact observed source identities. The second identity
// is the body produced by the 2026-10-22 SSO delivery; its original bytecode
// execution and its alpha-only relationship to the established module are
// checked by the current-delivery tests.
func liveCipherProfile(body string) (liveCipherFactoryProfile, bool) {
	if body == liveCipherFactoryBody {
		return liveCipherFactoryProfile{body: body,
			names:       [8]string{"t", "e", "n", "r", "o", "i", "a", "u"},
			exportNames: [3]string{"u", "r", "t"}}, true
	}
	if fmt.Sprintf("%x", sha256.Sum256([]byte(body))) == "34906953f6a875dda2bd74d684a0d432fc027b97decc2f30f4d08b9c17f54046" {
		return liveCipherFactoryProfile{body: body,
			names:       [8]string{"t", "e", "n", "r", "o", "i", "s", "l"},
			exportNames: [3]string{"l", "r", "t"}}, true
	}
	// Rotated delivery (2026-11-18): the minifier renames every local of the
	// same helper per serve. Accept a body only when it is the established
	// body under one consistent identifier renaming, then bind the names from
	// the body itself (shape first, names second; never match a minified name).
	if liveCipherCanonical(body) == liveCipherCanonical(liveCipherFactoryBody) {
		declared := liveCipherDeclaredNames.FindAllStringSubmatch(body, -1)
		exports := liveCipherExportNames.FindStringSubmatch(body)
		if len(declared) == 8 && exports != nil {
			profile := liveCipherFactoryProfile{body: body}
			for i, m := range declared {
				profile.names[i] = m[1]
			}
			parts := strings.Split(exports[1], ",")
			if len(parts) == 3 {
				copy(profile.exportNames[:], parts)
				return profile, true
			}
		}
	}
	return liveCipherFactoryProfile{}, false
}

var (
	liveCipherDeclaredNames = regexp.MustCompile(`function ([A-Za-z_$][A-Za-z0-9_$]*)\(`)
	liveCipherExportNames   = regexp.MustCompile(`return\[([A-Za-z_$][A-Za-z0-9_$]*(?:,[A-Za-z_$][A-Za-z0-9_$]*){2})\];\}\)$`)
	liveCipherFixedWords    = map[string]bool{"return": true, "function": true, "var": true, "for": true,
		"if": true, "else": true, "while": true, "throw": true, "new": true, "Error": true, "Math": true}
)

// liveCipherCanonical replaces every binding identifier (not a keyword, not a
// global the helper reads, not a property after '.', not inside a string) by
// its first-occurrence index. Two bodies with equal canonical text differ only
// by a consistent one-to-one renaming.
func liveCipherCanonical(body string) string {
	var out strings.Builder
	seen := map[string]int{}
	for i := 0; i < len(body); {
		c := body[i]
		switch {
		case c == '"' || c == '\'':
			j := i + 1
			for j < len(body) && body[j] != c {
				if body[j] == '\\' {
					j++
				}
				j++
			}
			if j < len(body) {
				j++
			}
			out.WriteString(body[i:j])
			i = j
		case c == '_' || c == '$' || (c|0x20 >= 'a' && c|0x20 <= 'z'):
			j := i + 1
			for j < len(body) && (body[j] == '_' || body[j] == '$' || (body[j]|0x20 >= 'a' && body[j]|0x20 <= 'z') || (body[j] >= '0' && body[j] <= '9')) {
				j++
			}
			word := body[i:j]
			if liveCipherFixedWords[word] || (i > 0 && body[i-1] == '.') {
				out.WriteString(word)
			} else {
				k, ok := seen[word]
				if !ok {
					k = len(seen)
					seen[word] = k
				}
				fmt.Fprintf(&out, "#%d", k)
			}
			i = j
		case c >= '0' && c <= '9':
			j := i + 1
			for j < len(body) && ((body[j] >= '0' && body[j] <= '9') || body[j] == '.' || body[j]|0x20 == 'x' || (body[j]|0x20 >= 'a' && body[j]|0x20 <= 'f')) {
				j++
			}
			out.WriteString(body[i:j])
			i = j
		default:
			out.WriteByte(c)
			i++
		}
	}
	return out.String()
}

func (r *LiveCoreRealm) compileDynamicFunction(args []LiveValue) (LiveValue, error) {
	texts := make([]string, len(args))
	for i, value := range args {
		text, err := r.Coercion.ToString(value)
		if err != nil {
			return LiveValue{}, err
		}
		texts[i] = text
	}
	parameters, body := "", ""
	if len(texts) != 0 {
		parameters = strings.Join(texts[:len(texts)-1], ",")
		body = texts[len(texts)-1]
	}
	source := "function anonymous(" + parameters + "\n) {\n" + body + "\n}"
	if parameters == "" && body == "" {
		function, err := NewLiveFunction(r.Functions, LiveFunctionOptions{Name: "anonymous", Length: 0, Constructor: true, Source: source}, func(LiveValue, []LiveValue) (LiveValue, error) {
			return LivePrimitive(Undefined()), nil
		})
		return LiveValue{Object: function}, err
	}
	if parameters == "" && (body == "Function.__proto__.toString.call()" || body == "Error.toString.call(1)") {
		global, path, callArgs := "Function", []string{"__proto__", "toString"}, []LiveValue{}
		if body == "Error.toString.call(1)" {
			global, path, callArgs = "Error", []string{"toString"}, []LiveValue{LivePrimitive(Number(1))}
		}
		function, err := NewLiveFunction(r.Functions, LiveFunctionOptions{Name: "anonymous", Length: 0, Constructor: true, Source: source}, func(LiveValue, []LiveValue) (LiveValue, error) {
			if r.DynamicFrame != nil {
				r.NativeFrames = append(r.NativeFrames, r.DynamicFrame(body))
				defer func() { r.NativeFrames = r.NativeFrames[:len(r.NativeFrames)-1] }()
			}
			target, err := r.Global.Get(LivePrimitive(String(global)))
			if err != nil {
				return LiveValue{}, err
			}
			for _, key := range path {
				if target, err = r.GetProperty(target, LivePrimitive(String(key))); err != nil {
					return LiveValue{}, err
				}
			}
			call, err := r.GetProperty(target, LivePrimitive(String("call")))
			if err != nil {
				return LiveValue{}, err
			}
			_, err = liveInvoke(call, target, callArgs)
			return LivePrimitive(Undefined()), err
		})
		return LiveValue{Object: function}, err
	}
	if parameters == "e,v" && body == liveSrcdocSetterBody {
		// Observed in Node, goja and Frida QJS (evidence/2026-10-17/srcdoc/):
		// name "anonymous", length 2, sloppy PutValue e.srcdoc = v with no
		// conversion of v, undefined result; nullish e throws the V8 wording.
		function, err := NewLiveFunction(r.Functions, LiveFunctionOptions{Name: "anonymous", Length: 2, Constructor: true, Source: source}, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			target, value := liveArgument(args, 0), liveArgument(args, 1)
			key := LivePrimitive(String("srcdoc"))
			if liveNullish(target) {
				return LiveValue{}, r.liveV8NullishAccess(target, key, true)
			}
			object, err := r.ToObject(target)
			if err != nil {
				return LiveValue{}, err
			}
			return LivePrimitive(Undefined()), object.Object.Set(key, value)
		})
		return LiveValue{Object: function}, err
	}
	if m := liveClassExtendsBody.FindStringSubmatch(body); parameters == "" && m != nil {
		// Anti-tamper probe. Observed (evidence/2026-10-17/kekko/original/):
		// compiles to a length-0 "anonymous" function; each call or construct
		// reads the global Function, then its "toString", and throws a fresh
		// TypeError when that value is not a constructor (null would create
		// the class). The message is engine-specific; this port uses the V8
		// wording (Node oracle, Chrome target), which embeds the value's
		// source text. goja and QJS word it differently.
		run := func() (LiveValue, error) {
			if present, err := r.Global.Has(LivePrimitive(String(m[2]))); err != nil || !present {
				return LiveValue{}, fmt.Errorf("missing global %q requires intrinsic ReferenceError support (%v)", m[2], err)
			}
			ctor, err := r.Global.Get(LivePrimitive(String(m[2])))
			if err != nil {
				return LiveValue{}, err
			}
			parent := ctor
			for _, member := range strings.Split(strings.TrimPrefix(m[3], "."), ".") {
				if parent, err = r.GetProperty(parent, LivePrimitive(String(member))); err != nil {
					return LiveValue{}, err
				}
			}
			if parent.Primitive.Kind == KindNull && parent.Object == nil && parent.Symbol == nil {
				return LivePrimitive(Undefined()), nil
			}
			if liveIsConstructor(parent) {
				return LiveValue{}, fmt.Errorf("class extends a constructor requires a verified Go class implementation")
			}
			text, err := liveV8ClassParentText(parent)
			if err != nil {
				return LiveValue{}, err
			}
			return LiveValue{}, r.Coercion.typeError("Class extends value " + text + " is not a constructor or null")
		}
		function, err := NewLiveFunction(r.Functions, LiveFunctionOptions{Name: "anonymous", Length: 0, Constructor: true, Source: source}, func(LiveValue, []LiveValue) (LiveValue, error) { return run() })
		if err != nil {
			return LiveValue{}, err
		}
		function.construct = func([]LiveValue) (LiveValue, error) { return run() }
		return LiveValue{Object: function}, nil
	}
	if parameters == "" && body == livePermissionsStackBody {
		// Stack probe. Observed in Node, goja and Frida QJS
		// (evidence/2026-10-17/permissions/original/): length 0; each call reads
		// the global navigator, then .permissions, then .query (V8 nullish
		// wording when absent), calls query() with no arguments and the
		// permissions object as receiver, then calls .catch on the result with
		// the arrow e => e.stack (name "", length 1, no prototype); the
		// function returns undefined.
		arrow, err := NewLiveFunction(r.Functions, LiveFunctionOptions{Name: "", Length: 1, Source: "e => e.stack"}, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			return r.GetProperty(liveArgument(args, 0), LivePrimitive(String("stack")))
		})
		if err != nil {
			return LiveValue{}, err
		}
		function, err := NewLiveFunction(r.Functions, LiveFunctionOptions{Name: "anonymous", Length: 0, Constructor: true, Source: source}, func(LiveValue, []LiveValue) (LiveValue, error) {
			present, err := r.Global.Has(LivePrimitive(String("navigator")))
			if err != nil {
				return LiveValue{}, err
			}
			if !present {
				return LiveValue{}, fmt.Errorf("missing global navigator requires intrinsic ReferenceError support")
			}
			navigator, err := r.Global.Get(LivePrimitive(String("navigator")))
			if err != nil {
				return LiveValue{}, err
			}
			permissions, err := r.GetProperty(navigator, LivePrimitive(String("permissions")))
			if err != nil {
				return LiveValue{}, err
			}
			query, err := r.GetProperty(permissions, LivePrimitive(String("query")))
			if err != nil {
				return LiveValue{}, err
			}
			result, err := liveInvoke(query, permissions, nil)
			if err != nil {
				return LiveValue{}, err
			}
			catch, err := r.GetProperty(result, LivePrimitive(String("catch")))
			if err != nil {
				return LiveValue{}, err
			}
			if _, err = liveInvoke(catch, result, []LiveValue{{Object: arrow}}); err != nil {
				return LiveValue{}, err
			}
			return LivePrimitive(Undefined()), nil
		})
		return LiveValue{Object: function}, err
	}
	cipherProfile, cipherOK := liveCipherProfile(body)
	if parameters != "" || !cipherOK {
		return LiveValue{}, fmt.Errorf("dynamic Function requires a verified source-bound Go compiler for this parameter/body text (params %q, body %q)", parameters, body)
	}
	function, err := NewLiveFunction(r.Functions, LiveFunctionOptions{
		Name: "anonymous", Length: 0, Constructor: true,
		Source: source,
	}, func(LiveValue, []LiveValue) (LiveValue, error) {
		return r.newLiveCipherFactory(cipherProfile)
	})
	return LiveValue{Object: function}, err
}

// These internal V8 error forms do not invoke user coercions. In particular,
// Symbol.toStringTag cannot turn an ordinary object into a browser class.
func liveV8ClassParentText(value LiveValue) (string, error) {
	if source, ok := value.Object.(interface{ FunctionSource() string }); ok {
		return source.FunctionSource(), nil
	}
	if native, ok := value.Object.(interface{ V8DisplayName() string }); ok && native.V8DisplayName() != "" {
		return "#<" + native.V8DisplayName() + ">", nil
	}
	if value.Symbol != nil {
		return "Symbol(" + value.Symbol.Description() + ")", nil
	}
	if value.Object == nil {
		return toString(value.Primitive), nil
	}
	switch value.Object.(type) {
	case *LiveArray:
		return "[object Array]", nil
	case *LiveRegExp:
		return "[object RegExp]", nil
	case *LiveDateObject:
		return "[object Date]", nil
	case *LiveOrdinaryObject:
		return "#<Object>", nil
	}
	return "", fmt.Errorf("class extends a non-function value requires a verified V8 value rendering for %T", value.Object)
}

func (r *LiveCoreRealm) newLiveCipherFactory(profile liveCipherFactoryProfile) (LiveValue, error) {
	// The outer compiled function evaluates this expression on every call, so
	// both factory identity and its own ordinary prototype must be fresh.
	source := strings.TrimSuffix(strings.TrimPrefix(profile.body, "return ("), ")")
	factory, err := NewLiveFunction(r.Functions, LiveFunctionOptions{Constructor: true, Source: source}, func(LiveValue, []LiveValue) (LiveValue, error) {
		return r.newLiveCipherModule(profile)
	})
	return LiveValue{Object: factory}, err
}

// Each factory invocation owns eight ordinary function identities. Internal
// calls use these lexical bindings, even if the exported array or function
// properties are changed by a callback.
type liveCipherModule struct {
	realm                  *LiveCoreRealm
	t, e, n, r, o, i, a, u LiveValue
}

func (r *LiveCoreRealm) newLiveCipherModule(profile liveCipherFactoryProfile) (LiveValue, error) {
	m := &liveCipherModule{realm: r}
	items := []struct {
		name   string
		length float64
		target *LiveValue
		body   func(LiveValue, []LiveValue) (LiveValue, error)
	}{
		{profile.names[0], 2, &m.t, m.readBlock},
		{profile.names[1], 3, &m.e, m.writeBlock},
		{profile.names[2], 2, &m.n, m.encryptBlock},
		{profile.names[3], 5, &m.r, m.chainBlock},
		{profile.names[4], 2, &m.o, m.readWord},
		{profile.names[5], 1, &m.i, m.readIV},
		{profile.names[6], 1, &m.a, m.readKey},
		{profile.names[7], 3, &m.u, m.encrypt},
	}
	for index, item := range items {
		start := strings.Index(profile.body, "function "+item.name+"(")
		endMarker := "return[" + strings.Join(profile.exportNames[:], ",") + "];"
		if index+1 < len(items) {
			endMarker = "function " + items[index+1].name + "("
		}
		end := strings.Index(profile.body, endMarker)
		if start < 0 || end <= start {
			return LiveValue{}, fmt.Errorf("verified cipher helper source boundary is missing")
		}
		function, err := NewLiveFunction(r.Functions, LiveFunctionOptions{
			Name: item.name, Length: item.length, Constructor: true,
			Source: profile.body[start:end],
		}, item.body)
		if err != nil {
			return LiveValue{}, err
		}
		*item.target = LiveValue{Object: function}
	}
	return r.arrayValues([]LiveValue{m.u, m.r, m.t})
}

// An evaluation retains the first abrupt completion. Nested method calls are
// written in source evaluation order: Go evaluates these calls left-to-right,
// and every later helper becomes inert after an error. Coercion stays inside
// Binary, after both operands have been evaluated, as in the source.
type liveCipherEval struct {
	realm *LiveCoreRealm
	err   error
}

func liveCipherNumber(n float64) LiveValue { return LivePrimitive(Number(n)) }
func liveCipherString(s string) LiveValue  { return LivePrimitive(String(s)) }

func (x *liveCipherEval) get(base, key LiveValue) (value LiveValue) {
	if x.err == nil {
		value, x.err = x.realm.GetProperty(base, key)
	}
	return value
}
func (x *liveCipherEval) global(name string) LiveValue {
	if x.err != nil {
		return LiveValue{}
	}
	key := liveCipherString(name)
	var exists bool
	exists, x.err = x.realm.Global.Has(key)
	if x.err == nil && !exists {
		x.err = fmt.Errorf("source-bound missing global %q requires intrinsic ReferenceError support", name)
	}
	return x.get(LiveValue{Object: x.realm.Global}, key)
}
func (x *liveCipherEval) binary(operator string, left, right LiveValue) (value LiveValue) {
	if x.err == nil {
		value, x.err = x.realm.Coercion.Binary(operator, left, right)
	}
	return value
}
func (x *liveCipherEval) array(values ...LiveValue) (value LiveValue) {
	if x.err == nil {
		value, x.err = x.realm.arrayValues(values)
	}
	return value
}
func (x *liveCipherEval) call(target, receiver LiveValue, args ...LiveValue) (value LiveValue) {
	if x.err == nil {
		if !liveIsCallable(target) {
			x.err = x.realm.Coercion.typeError("source-bound call target is not callable")
		} else {
			value, x.err = liveInvoke(target, receiver, args)
		}
	}
	return value
}
func (x *liveCipherEval) invoke(target LiveValue, args ...LiveValue) LiveValue {
	return x.call(target, LivePrimitive(Undefined()), args...)
}
func (x *liveCipherEval) set(base, key, value LiveValue) {
	if x.err == nil {
		x.err = x.realm.SetProperty(base, key, value)
	}
}
func (x *liveCipherEval) truth(value LiveValue) bool {
	return x.err == nil && liveTruthy(value)
}
func (x *liveCipherEval) throwError(message string) {
	constructor := x.global("Error")
	if x.err != nil {
		return
	}
	if !liveIsConstructor(constructor) {
		x.err = x.realm.Coercion.typeError("Error is not a constructor")
		return
	}
	value, err := constructor.Object.(LiveConstructable).Construct([]LiveValue{liveCipherString(message)})
	if err != nil {
		x.err = err
		return
	}
	x.err = &LiveThrown{Value: value}
}

func (m *liveCipherModule) readWord(_ LiveValue, args []LiveValue) (LiveValue, error) {
	x := liveCipherEval{realm: m.realm}
	s, c := liveArgument(args, 0), liveArgument(args, 1)
	value := x.binary("<<", x.get(s, c), liveCipherNumber(24))
	value = x.binary("|", value, x.binary("<<", x.get(s, x.binary("+", c, liveCipherNumber(1))), liveCipherNumber(16)))
	value = x.binary("|", value, x.binary("<<", x.get(s, x.binary("+", c, liveCipherNumber(2))), liveCipherNumber(8)))
	value = x.binary("|", value, x.binary("<<", x.get(s, x.binary("+", c, liveCipherNumber(3))), liveCipherNumber(0)))
	return value, x.err
}

func (m *liveCipherModule) readBlock(_ LiveValue, args []LiveValue) (LiveValue, error) {
	x := liveCipherEval{realm: m.realm}
	s, c := liveArgument(args, 0), liveArgument(args, 1)
	offset := x.binary("*", c, liveCipherNumber(8))
	value := x.array(x.invoke(m.o, s, offset), x.invoke(m.o, s, x.binary("+", offset, liveCipherNumber(4))))
	return value, x.err
}

func (m *liveCipherModule) writeBlock(_ LiveValue, args []LiveValue) (LiveValue, error) {
	x := liveCipherEval{realm: m.realm}
	s, c, pair := liveArgument(args, 0), liveArgument(args, 1), liveArgument(args, 2)
	left := x.get(pair, liveCipherNumber(0))
	right := x.get(pair, liveCipherNumber(1))
	offset := x.binary("*", c, liveCipherNumber(8))
	for index := 0; index < 8 && x.err == nil; index++ {
		key := offset
		if index != 0 {
			key = x.binary("+", offset, liveCipherNumber(float64(index)))
		}
		word := left
		if index >= 4 {
			word = right
		}
		if index%4 != 3 {
			word = x.binary(">>", word, liveCipherNumber(float64(24-8*(index%4))))
		}
		x.set(s, key, x.binary("&", word, liveCipherNumber(255)))
	}
	return LivePrimitive(Undefined()), x.err
}

// liveCipherOwnNumbers reads the first n elements of a plain array whose
// elements are own data properties holding numbers. Reading those is free of
// side effects, so the native round below is exactly the evaluated source.
// Anything else (proxy, accessor, hole, non-number) returns false.
func liveCipherOwnNumbers(v LiveValue, out []float64) bool {
	array, ok := v.Object.(*LiveArray)
	if !ok {
		return false
	}
	for i := range out {
		p, exists, err := array.OwnProperty(LivePrimitive(String(FormatNumber(float64(i)))))
		if err != nil || !exists || p.Accessor || p.Value.Object != nil || p.Value.Symbol != nil || p.Value.Primitive.Kind != KindNumber {
			return false
		}
		out[i] = p.Value.Primitive.Num
	}
	return true
}

// encryptBlockNative is encryptBlock's 32 rounds in Go numbers: each JS
// operator applied with its own ToInt32/IEEE semantics, in source order.
func encryptBlockNative(key [4]float64, left, right float64) (float64, float64) {
	sum := 0.0
	round := func(value, other, k float64) float64 {
		o := toInt32(other)
		mix := float64(toInt32(float64(o<<4^o>>5)+other) ^ toInt32(sum+k))
		return float64(toInt32(value + mix))
	}
	for i := 0; i < 32; i++ {
		left = round(left, right, key[toInt32(sum)&3])
		sum = float64(toInt32(sum + 2654435769))
		right = round(right, left, key[(toInt32(sum)>>11)&3])
	}
	return left, right
}

func (m *liveCipherModule) encryptBlock(_ LiveValue, args []LiveValue) (LiveValue, error) {
	x := liveCipherEval{realm: m.realm}
	s, c := liveArgument(args, 0), liveArgument(args, 1)
	var key [4]float64
	var pair [2]float64
	if liveCipherOwnNumbers(s, key[:]) && liveCipherOwnNumbers(c, pair[:]) {
		left, right := encryptBlockNative(key, pair[0], pair[1])
		value := x.array(liveCipherNumber(left), liveCipherNumber(right))
		return value, x.err
	}
	left := x.get(c, liveCipherNumber(0))
	right := x.get(c, liveCipherNumber(1))
	sum := liveCipherNumber(0)
	for round := 0; round < 32 && x.err == nil; round++ {
		left = x.binary("|", x.binary("+", left,
			x.binary("^",
				x.binary("+", x.binary("^", x.binary("<<", right, liveCipherNumber(4)), x.binary(">>", right, liveCipherNumber(5))), right),
				x.binary("+", sum, x.get(s, x.binary("&", sum, liveCipherNumber(3)))))), liveCipherNumber(0))
		sum = x.binary("|", x.binary("+", sum, liveCipherNumber(2654435769)), liveCipherNumber(0))
		right = x.binary("|", x.binary("+", right,
			x.binary("^",
				x.binary("+", x.binary("^", x.binary("<<", left, liveCipherNumber(4)), x.binary(">>", left, liveCipherNumber(5))), left),
				x.binary("+", sum, x.get(s, x.binary("&", x.binary(">>", sum, liveCipherNumber(11)), liveCipherNumber(3)))))), liveCipherNumber(0))
	}
	value := x.array(left, right)
	return value, x.err
}

func (m *liveCipherModule) chainBlock(_ LiveValue, args []LiveValue) (LiveValue, error) {
	x := liveCipherEval{realm: m.realm}
	s, previous, pair := liveArgument(args, 0), liveArgument(args, 1), liveArgument(args, 2)
	out, index := liveArgument(args, 3), liveArgument(args, 4)
	previousLeft := x.get(previous, liveCipherNumber(0))
	previousRight := x.get(previous, liveCipherNumber(1))
	left := x.get(pair, liveCipherNumber(0))
	right := x.get(pair, liveCipherNumber(1))
	value := x.invoke(m.n, s, x.array(x.binary("^", left, previousLeft), x.binary("^", right, previousRight)))
	x.invoke(m.e, out, index, value)
	return value, x.err
}

func (m *liveCipherModule) readIV(_ LiveValue, args []LiveValue) (LiveValue, error) {
	x := liveCipherEval{realm: m.realm}
	s := liveArgument(args, 0)
	if x.truth(x.binary("!==", x.get(s, liveCipherString("length")), liveCipherNumber(8))) {
		x.throwError("iv must be 64-bit")
	}
	value := x.array(x.invoke(m.o, s, liveCipherNumber(0)), x.invoke(m.o, s, liveCipherNumber(4)))
	return value, x.err
}

func (m *liveCipherModule) readKey(_ LiveValue, args []LiveValue) (LiveValue, error) {
	x := liveCipherEval{realm: m.realm}
	s := liveArgument(args, 0)
	if x.truth(x.binary("!==", x.get(s, liveCipherString("length")), liveCipherNumber(16))) {
		x.throwError("key must be 128-bit")
	}
	value := x.array(x.invoke(m.o, s, liveCipherNumber(0)), x.invoke(m.o, s, liveCipherNumber(4)), x.invoke(m.o, s, liveCipherNumber(8)), x.invoke(m.o, s, liveCipherNumber(12)))
	return value, x.err
}

func (m *liveCipherModule) encrypt(_ LiveValue, args []LiveValue) (LiveValue, error) {
	x := liveCipherEval{realm: m.realm}
	s, c, message := liveArgument(args, 0), liveArgument(args, 1), liveArgument(args, 2)
	key := x.invoke(m.a, s)
	iv := x.invoke(m.i, c)
	queue := x.array()
	mathObject := x.global("Math")
	blocks := x.call(x.get(mathObject, liveCipherString("ceil")), mathObject,
		x.binary("/", x.get(message, liveCipherString("length")), liveCipherNumber(8)))
	next, outputIndex := 0., 0.
	out := x.array()
	previous := x.invoke(m.r, key, x.array(liveCipherNumber(0), liveCipherNumber(0)), iv, out, liveCipherNumber(outputIndex))
	outputIndex++
	x.call(x.get(queue, liveCipherString("push")), queue, x.array(liveCipherNumber(0), x.get(message, liveCipherString("length"))))
	iterations := 0
	step := func() bool {
		if x.err != nil {
			return false
		}
		if iterations >= liveArgumentLimit(m.realm.ArgumentLimit) {
			x.err = fmt.Errorf("source-bound cipher exceeds configured iteration limit")
			return false
		}
		iterations++
		return true
	}
	for x.truth(x.binary("<", x.get(queue, liveCipherString("length")), liveCipherNumber(5))) &&
		x.truth(x.binary("<", liveCipherNumber(next), blocks)) {
		if !step() {
			break
		}
		push := x.get(queue, liveCipherString("push"))
		index := next
		next++
		x.call(push, queue, x.invoke(m.t, message, liveCipherNumber(index)))
	}
	selected := liveCipherNumber(0)
	for x.truth(x.binary(">", x.get(queue, liveCipherString("length")), liveCipherNumber(0))) {
		if !step() {
			break
		}
		selected = x.binary("%", x.binary("+", selected, x.get(previous, liveCipherNumber(0))), x.get(queue, liveCipherString("length")))
		if x.truth(x.binary("<", selected, liveCipherNumber(0))) {
			selected = x.binary("+", selected, x.get(queue, liveCipherString("length")))
		}
		pair := x.get(queue, selected)
		previous = x.invoke(m.r, key, previous, pair, out, liveCipherNumber(outputIndex))
		outputIndex++
		if x.truth(x.binary("<", liveCipherNumber(next), blocks)) {
			index := next
			next++
			x.set(queue, selected, x.invoke(m.t, message, liveCipherNumber(index)))
		} else {
			x.call(x.get(queue, liveCipherString("splice")), queue, selected, liveCipherNumber(1))
		}
	}
	return out, x.err
}
