package vm

// A tiny pure-Go evaluator for the opaque predicates guarding the U reader's
// operand-tag arms (2026-10-27). The arms look like
//
//	if(a===e[3]&&(t.$x===void 0?t.$x=(<opaque>):t.$x))return!!(<opaque>)
//
// and the opaque parts use only literals, Math, Date.now()&0, JSON.parse,
// Object.getPrototypeOf, String/parseFloat/parseInt/isFinite, typeof, void,
// array .length/.concat/.join, string .search/.replace/.match, regex
// .test/.exec and small IIFEs. Evaluating them tells which arm is live and
// what it returns, so the decoder tags are known without trial runs (one VM
// run per solve instead of up to 24). It is not a JavaScript engine: anything
// outside this closed grammar is an error and the caller falls back to the
// candidate search.

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type opqKind int

const (
	opqUndef opqKind = iota
	opqNull
	opqBool
	opqNum
	opqStr
	opqArr
	opqRegex
	opqFunc
	opqObj
)

type opqVal struct {
	k   opqKind
	b   bool
	n   float64
	s   string
	arr []opqVal
	re  *regexp.Regexp
	fn  *opqNode
	obj map[string]opqVal
	nat func(this opqVal, args []opqVal) (opqVal, error)
}

var opqUndefined = opqVal{k: opqUndef}

func opqNumber(n float64) opqVal { return opqVal{k: opqNum, n: n} }
func opqString(s string) opqVal  { return opqVal{k: opqStr, s: s} }
func opqBoolean(b bool) opqVal   { return opqVal{k: opqBool, b: b} }

// --- tokens ---------------------------------------------------------------

type opqTok struct {
	kind string // num str re id p eof
	text string
	num  float64
}

func opqLex(src string) ([]opqTok, error) {
	toks := []opqTok{}
	puncts := []string{"===", "!==", ">>>", "==", "!=", "<=", ">=", "&&", "||", ">>", "<<",
		"(", ")", "[", "]", "{", "}", ",", ";", ".", "?", ":", "=", "+", "-", "*", "/", "%",
		"!", "~", "&", "|", "^", "<", ">"}
	regexAllowed := func() bool {
		if len(toks) == 0 {
			return true
		}
		last := toks[len(toks)-1]
		if last.kind == "num" || last.kind == "str" || last.kind == "re" {
			return false
		}
		if last.kind == "id" {
			return last.text == "return" || last.text == "typeof"
		}
		return last.text != ")" && last.text != "]"
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\n' || c == '\t':
			i++
		case c >= '0' && c <= '9' || (c == '.' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9'):
			j := i
			for j < len(src) && (src[j] >= '0' && src[j] <= '9' || src[j] == '.' || src[j] == 'e' || src[j] == 'x' ||
				src[j] >= 'a' && src[j] <= 'f' || src[j] >= 'A' && src[j] <= 'F') {
				j++
			}
			text := src[i:j]
			var n float64
			if strings.HasPrefix(text, "0x") {
				v, err := strconv.ParseInt(text[2:], 16, 64)
				if err != nil {
					return nil, err
				}
				n = float64(v)
			} else {
				v, err := strconv.ParseFloat(text, 64)
				if err != nil {
					return nil, err
				}
				n = v
			}
			toks = append(toks, opqTok{kind: "num", text: text, num: n})
			i = j
		case c == '"' || c == '\'':
			j := i + 1
			var b strings.Builder
			for j < len(src) && src[j] != c {
				if src[j] == '\\' && j+1 < len(src) {
					j++
				}
				b.WriteByte(src[j])
				j++
			}
			toks = append(toks, opqTok{kind: "str", text: b.String()})
			i = j + 1
		case c == '/' && regexAllowed():
			j, class := i+1, false
			for j < len(src) && (src[j] != '/' || class) {
				if src[j] == '\\' {
					j++
				} else if src[j] == '[' {
					class = true
				} else if src[j] == ']' {
					class = false
				}
				j++
			}
			body := src[i+1 : j]
			j++
			k := j
			for k < len(src) && src[k] >= 'a' && src[k] <= 'z' {
				k++
			}
			toks = append(toks, opqTok{kind: "re", text: body + "/" + src[j:k]})
			i = k
		case c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			j := i
			for j < len(src) && (src[j] == '_' || src[j] == '$' || src[j] >= 'a' && src[j] <= 'z' ||
				src[j] >= 'A' && src[j] <= 'Z' || src[j] >= '0' && src[j] <= '9') {
				j++
			}
			toks = append(toks, opqTok{kind: "id", text: src[i:j]})
			i = j
		default:
			matched := false
			for _, p := range puncts {
				if strings.HasPrefix(src[i:], p) {
					toks = append(toks, opqTok{kind: "p", text: p})
					i += len(p)
					matched = true
					break
				}
			}
			if !matched {
				return nil, fmt.Errorf("opaque: unexpected %q", c)
			}
		}
	}
	return append(toks, opqTok{kind: "eof"}), nil
}

// --- AST ------------------------------------------------------------------

type opqNode struct {
	op       string // lit id member index call new unary binary logical cond assign arr obj func seq
	val      opqVal
	name     string
	a, b, c  *opqNode
	args     []*opqNode
	params   []string
	body     []*opqNode // statements: var decls (assign) and a final return
	isReturn bool
}

type opqParser struct {
	toks []opqTok
	pos  int
}

func (p *opqParser) peek() opqTok { return p.toks[p.pos] }
func (p *opqParser) next() opqTok { t := p.toks[p.pos]; p.pos++; return t }
func (p *opqParser) is(text string) bool {
	t := p.peek()
	return (t.kind == "p" || t.kind == "id") && t.text == text
}
func (p *opqParser) expect(text string) error {
	if !p.is(text) {
		return fmt.Errorf("opaque: want %q got %q", text, p.peek().text)
	}
	p.pos++
	return nil
}

var opqBinPrec = map[string]int{"||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "===": 6, "!==": 6,
	"<": 7, ">": 7, "<=": 7, ">=": 7, "in": 7, "instanceof": 7, "<<": 8, ">>": 8, ">>>": 8,
	"+": 9, "-": 9, "*": 10, "/": 10, "%": 10}

func (p *opqParser) expr() (*opqNode, error) {
	n, err := p.assign()
	if err != nil {
		return nil, err
	}
	for p.is(",") {
		p.next()
		r, err := p.assign()
		if err != nil {
			return nil, err
		}
		n = &opqNode{op: "seq", a: n, b: r}
	}
	return n, nil
}

func (p *opqParser) assign() (*opqNode, error) {
	n, err := p.cond()
	if err != nil {
		return nil, err
	}
	if p.is("=") {
		p.next()
		r, err := p.assign()
		if err != nil {
			return nil, err
		}
		return &opqNode{op: "assign", a: n, b: r}, nil
	}
	return n, nil
}

func (p *opqParser) cond() (*opqNode, error) {
	n, err := p.binary(1)
	if err != nil {
		return nil, err
	}
	if p.is("?") {
		p.next()
		a, err := p.assign()
		if err != nil {
			return nil, err
		}
		if err = p.expect(":"); err != nil {
			return nil, err
		}
		b, err := p.assign()
		if err != nil {
			return nil, err
		}
		return &opqNode{op: "cond", a: n, b: a, c: b}, nil
	}
	return n, nil
}

func (p *opqParser) binary(min int) (*opqNode, error) {
	left, err := p.unary()
	if err != nil {
		return nil, err
	}
	for {
		t := p.peek()
		prec, ok := opqBinPrec[t.text]
		if !ok || (t.kind != "p" && t.kind != "id") || prec < min {
			return left, nil
		}
		p.next()
		right, err := p.binary(prec + 1)
		if err != nil {
			return nil, err
		}
		op := "binary"
		if t.text == "&&" || t.text == "||" {
			op = "logical"
		}
		left = &opqNode{op: op, name: t.text, a: left, b: right}
	}
}

func (p *opqParser) unary() (*opqNode, error) {
	t := p.peek()
	if (t.kind == "p" && (t.text == "!" || t.text == "-" || t.text == "+" || t.text == "~")) ||
		(t.kind == "id" && (t.text == "typeof" || t.text == "void")) {
		p.next()
		a, err := p.unary()
		if err != nil {
			return nil, err
		}
		return &opqNode{op: "unary", name: t.text, a: a}, nil
	}
	return p.postfix()
}

func (p *opqParser) postfix() (*opqNode, error) {
	var n *opqNode
	var err error
	if p.is("new") {
		p.next()
		callee, err := p.primary()
		if err != nil {
			return nil, err
		}
		args := []*opqNode{}
		if p.is("(") {
			if args, err = p.arguments(); err != nil {
				return nil, err
			}
		}
		n = &opqNode{op: "new", a: callee, args: args}
	} else if n, err = p.primary(); err != nil {
		return nil, err
	}
	for {
		switch {
		case p.is("."):
			p.next()
			name := p.next()
			n = &opqNode{op: "member", a: n, name: name.text}
		case p.is("["):
			p.next()
			idx, err := p.expr()
			if err != nil {
				return nil, err
			}
			if err = p.expect("]"); err != nil {
				return nil, err
			}
			n = &opqNode{op: "index", a: n, b: idx}
		case p.is("("):
			args, err := p.arguments()
			if err != nil {
				return nil, err
			}
			n = &opqNode{op: "call", a: n, args: args}
		default:
			return n, nil
		}
	}
}

func (p *opqParser) arguments() ([]*opqNode, error) {
	if err := p.expect("("); err != nil {
		return nil, err
	}
	args := []*opqNode{}
	for !p.is(")") {
		a, err := p.assign()
		if err != nil {
			return nil, err
		}
		args = append(args, a)
		if p.is(",") {
			p.next()
		}
	}
	p.next()
	return args, nil
}

func (p *opqParser) primary() (*opqNode, error) {
	t := p.next()
	switch t.kind {
	case "num":
		return &opqNode{op: "lit", val: opqNumber(t.num)}, nil
	case "str":
		return &opqNode{op: "lit", val: opqString(t.text)}, nil
	case "re":
		slash := strings.LastIndex(t.text, "/")
		pattern, flags := t.text[:slash], t.text[slash+1:]
		if strings.Contains(flags, "i") {
			pattern = "(?i)" + pattern
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, err
		}
		return &opqNode{op: "lit", val: opqVal{k: opqRegex, re: re}}, nil
	case "id":
		switch t.text {
		case "true", "false":
			return &opqNode{op: "lit", val: opqBoolean(t.text == "true")}, nil
		case "null":
			return &opqNode{op: "lit", val: opqVal{k: opqNull}}, nil
		case "function":
			return p.function()
		}
		return &opqNode{op: "id", name: t.text}, nil
	case "p":
		switch t.text {
		case "(":
			n, err := p.expr()
			if err != nil {
				return nil, err
			}
			return n, p.expect(")")
		case "[":
			items := []*opqNode{}
			for !p.is("]") {
				a, err := p.assign()
				if err != nil {
					return nil, err
				}
				items = append(items, a)
				if p.is(",") {
					p.next()
				}
			}
			p.next()
			return &opqNode{op: "arr", args: items}, nil
		case "{":
			if err := p.expect("}"); err != nil {
				return nil, err
			}
			return &opqNode{op: "obj"}, nil
		}
	}
	return nil, fmt.Errorf("opaque: unexpected token %q", t.text)
}

// function(params){ [var a=..,b=..;] return expr }
func (p *opqParser) function() (*opqNode, error) {
	if p.peek().kind == "id" {
		p.next()
	}
	if err := p.expect("("); err != nil {
		return nil, err
	}
	params := []string{}
	for !p.is(")") {
		params = append(params, p.next().text)
		if p.is(",") {
			p.next()
		}
	}
	p.next()
	if err := p.expect("{"); err != nil {
		return nil, err
	}
	body := []*opqNode{}
	for !p.is("}") {
		switch {
		case p.is("var"):
			p.next()
			for {
				name := p.next().text
				var init *opqNode = &opqNode{op: "lit", val: opqUndefined}
				if p.is("=") {
					p.next()
					v, err := p.assign()
					if err != nil {
						return nil, err
					}
					init = v
				}
				body = append(body, &opqNode{op: "assign", a: &opqNode{op: "id", name: name}, b: init})
				if !p.is(",") {
					break
				}
				p.next()
			}
		case p.is("return"):
			p.next()
			v, err := p.expr()
			if err != nil {
				return nil, err
			}
			body = append(body, &opqNode{op: "ret", a: v, isReturn: true})
		default:
			v, err := p.expr()
			if err != nil {
				return nil, err
			}
			body = append(body, v)
		}
		if p.is(";") {
			p.next()
		}
	}
	p.next()
	return &opqNode{op: "func", params: params, body: body}, nil
}

// --- evaluation -------------------------------------------------------------

type opqEnv struct {
	vars   map[string]opqVal
	parent *opqEnv
}

func (e *opqEnv) get(name string) (opqVal, bool) {
	for s := e; s != nil; s = s.parent {
		if v, ok := s.vars[name]; ok {
			return v, true
		}
	}
	return opqUndefined, false
}

func (e *opqEnv) set(name string, v opqVal) {
	for s := e; s != nil; s = s.parent {
		if _, ok := s.vars[name]; ok {
			s.vars[name] = v
			return
		}
	}
	e.vars[name] = v
}

func opqToNumber(v opqVal) float64 {
	switch v.k {
	case opqNum:
		return v.n
	case opqBool:
		if v.b {
			return 1
		}
		return 0
	case opqNull:
		return 0
	case opqStr:
		s := strings.TrimSpace(v.s)
		if s == "" {
			return 0
		}
		if n, err := strconv.ParseFloat(s, 64); err == nil {
			return n
		}
		return math.NaN()
	case opqArr:
		return opqToNumber(opqString(opqToString(v)))
	}
	return math.NaN()
}

func opqToString(v opqVal) string {
	switch v.k {
	case opqUndef:
		return "undefined"
	case opqNull:
		return "null"
	case opqBool:
		return strconv.FormatBool(v.b)
	case opqNum:
		return FormatNumber(v.n)
	case opqStr:
		return v.s
	case opqArr:
		parts := make([]string, len(v.arr))
		for i, x := range v.arr {
			if x.k != opqUndef && x.k != opqNull {
				parts[i] = opqToString(x)
			}
		}
		return strings.Join(parts, ",")
	}
	return "[object]"
}

func opqTruthy(v opqVal) bool {
	switch v.k {
	case opqUndef, opqNull:
		return false
	case opqBool:
		return v.b
	case opqNum:
		return v.n != 0 && !math.IsNaN(v.n)
	case opqStr:
		return v.s != ""
	}
	return true
}

func opqToInt32(v opqVal) int32 { return int32(toUint32(opqToNumber(v))) }

func opqStrictEq(a, b opqVal) bool {
	if a.k != b.k {
		return false
	}
	switch a.k {
	case opqUndef, opqNull:
		return true
	case opqBool:
		return a.b == b.b
	case opqNum:
		return a.n == b.n
	case opqStr:
		return a.s == b.s
	}
	return false // distinct objects
}

func opqLooseEq(a, b opqVal) bool {
	if a.k == b.k {
		return opqStrictEq(a, b)
	}
	if (a.k == opqNull || a.k == opqUndef) && (b.k == opqNull || b.k == opqUndef) {
		return true
	}
	if a.k == opqNull || a.k == opqUndef || b.k == opqNull || b.k == opqUndef {
		return false
	}
	return opqToNumber(a) == opqToNumber(b)
}

type opqEval struct{ globals *opqEnv }

func newOpqEval() *opqEval {
	nat := func(f func(this opqVal, args []opqVal) (opqVal, error)) opqVal { return opqVal{k: opqFunc, nat: f} }
	arg := func(a []opqVal, i int) opqVal {
		if i < len(a) {
			return a[i]
		}
		return opqUndefined
	}
	num1 := func(f func(float64) float64) opqVal {
		return nat(func(_ opqVal, a []opqVal) (opqVal, error) { return opqNumber(f(opqToNumber(arg(a, 0)))), nil })
	}
	minmax := func(isMax bool) opqVal {
		return nat(func(_ opqVal, a []opqVal) (opqVal, error) {
			r := math.Inf(1)
			if isMax {
				r = math.Inf(-1)
			}
			for _, x := range a {
				n := opqToNumber(x)
				if math.IsNaN(n) {
					return opqNumber(math.NaN()), nil
				}
				if (isMax && n > r) || (!isMax && n < r) {
					r = n
				}
			}
			return opqNumber(r), nil
		})
	}
	mathObj := map[string]opqVal{"E": opqNumber(math.E), "PI": opqNumber(math.Pi), "LN2": opqNumber(math.Ln2),
		"LN10": opqNumber(math.Ln10), "SQRT2": opqNumber(math.Sqrt2), "LOG2E": opqNumber(math.Log2E),
		"LOG10E": opqNumber(math.Log10E), "SQRT1_2": opqNumber(math.Sqrt2 / 2),
		"abs": num1(math.Abs), "ceil": num1(math.Ceil), "floor": num1(math.Floor), "trunc": num1(math.Trunc),
		"round": num1(func(x float64) float64 { return math.Floor(x + 0.5) }),
		"sign": num1(func(x float64) float64 {
			switch {
			case x > 0:
				return 1
			case x < 0:
				return -1
			}
			return x
		}),
		"max": minmax(true), "min": minmax(false),
		"pow": nat(func(_ opqVal, a []opqVal) (opqVal, error) {
			return opqNumber(math.Pow(opqToNumber(arg(a, 0)), opqToNumber(arg(a, 1)))), nil
		}),
	}
	g := map[string]opqVal{
		"Math": {k: opqObj, obj: mathObj},
		"Date": {k: opqObj, obj: map[string]opqVal{"now": nat(func(opqVal, []opqVal) (opqVal, error) {
			return opqNumber(float64(time.Now().UnixMilli())), nil
		})}},
		"JSON": {k: opqObj, obj: map[string]opqVal{"parse": nat(func(_ opqVal, a []opqVal) (opqVal, error) {
			s := strings.TrimSpace(opqToString(arg(a, 0)))
			switch s {
			case "null":
				return opqVal{k: opqNull}, nil
			case "true", "false":
				return opqBoolean(s == "true"), nil
			}
			if n, err := strconv.ParseFloat(s, 64); err == nil {
				return opqNumber(n), nil
			}
			if len(s) >= 2 && s[0] == '"' {
				return opqString(s[1 : len(s)-1]), nil
			}
			return opqUndefined, fmt.Errorf("opaque: JSON.parse %q", s)
		})}},
		"Object": {k: opqObj, obj: map[string]opqVal{
			"prototype": {k: opqObj, obj: map[string]opqVal{"__objectPrototype": opqBoolean(true)}},
			"getPrototypeOf": nat(func(_ opqVal, a []opqVal) (opqVal, error) {
				if x := arg(a, 0); x.k == opqObj && x.obj["__objectPrototype"].b {
					return opqVal{k: opqNull}, nil
				}
				return opqUndefined, fmt.Errorf("opaque: getPrototypeOf of non-Object.prototype")
			})}},
		"String": nat(func(_ opqVal, a []opqVal) (opqVal, error) {
			if len(a) == 0 {
				return opqString(""), nil
			}
			return opqString(opqToString(a[0])), nil
		}),
		"Number":  nat(func(_ opqVal, a []opqVal) (opqVal, error) { return opqNumber(opqToNumber(arg(a, 0))), nil }),
		"Boolean": nat(func(_ opqVal, a []opqVal) (opqVal, error) { return opqBoolean(opqTruthy(arg(a, 0))), nil }),
		"isFinite": nat(func(_ opqVal, a []opqVal) (opqVal, error) {
			n := opqToNumber(arg(a, 0))
			return opqBoolean(!math.IsNaN(n) && !math.IsInf(n, 0)), nil
		}),
		"isNaN": nat(func(_ opqVal, a []opqVal) (opqVal, error) { return opqBoolean(math.IsNaN(opqToNumber(arg(a, 0)))), nil }),
		"parseFloat": nat(func(_ opqVal, a []opqVal) (opqVal, error) {
			s := strings.TrimSpace(opqToString(arg(a, 0)))
			end := 0
			for end < len(s) && (s[end] >= '0' && s[end] <= '9' || s[end] == '.' || (end == 0 && (s[end] == '-' || s[end] == '+'))) {
				end++
			}
			n, err := strconv.ParseFloat(s[:end], 64)
			if err != nil {
				return opqNumber(math.NaN()), nil
			}
			return opqNumber(n), nil
		}),
		"parseInt": nat(func(_ opqVal, a []opqVal) (opqVal, error) {
			s := strings.TrimSpace(opqToString(arg(a, 0)))
			radix := 10
			if r := arg(a, 1); r.k != opqUndef {
				radix = int(opqToNumber(r))
			}
			end := 0
			for end < len(s) && strings.ContainsRune("0123456789abcdefghijklmnopqrstuvwxyz"[:radix], rune(strings.ToLower(s)[end])) {
				end++
			}
			n, err := strconv.ParseInt(s[:end], radix, 64)
			if err != nil {
				return opqNumber(math.NaN()), nil
			}
			return opqNumber(float64(n)), nil
		}),
		"undefined": opqUndefined,
		"NaN":       opqNumber(math.NaN()),
		"Infinity":  opqNumber(math.Inf(1)),
	}
	return &opqEval{globals: &opqEnv{vars: g}}
}

func (ev *opqEval) member(obj opqVal, name string) (opqVal, error) {
	arg := func(a []opqVal, i int) opqVal {
		if i < len(a) {
			return a[i]
		}
		return opqUndefined
	}
	nat := func(f func(this opqVal, args []opqVal) (opqVal, error)) opqVal { return opqVal{k: opqFunc, nat: f} }
	switch obj.k {
	case opqObj:
		if v, ok := obj.obj[name]; ok {
			return v, nil
		}
		return opqUndefined, nil
	case opqArr:
		switch name {
		case "length":
			return opqNumber(float64(len(obj.arr))), nil
		case "concat":
			return nat(func(this opqVal, a []opqVal) (opqVal, error) {
				out := append([]opqVal{}, this.arr...)
				for _, x := range a {
					if x.k == opqArr {
						out = append(out, x.arr...)
					} else {
						out = append(out, x)
					}
				}
				return opqVal{k: opqArr, arr: out}, nil
			}), nil
		case "join":
			return nat(func(this opqVal, a []opqVal) (opqVal, error) {
				sep := ","
				if s := arg(a, 0); s.k != opqUndef {
					sep = opqToString(s)
				}
				parts := make([]string, len(this.arr))
				for i, x := range this.arr {
					if x.k != opqUndef && x.k != opqNull {
						parts[i] = opqToString(x)
					}
				}
				return opqString(strings.Join(parts, sep)), nil
			}), nil
		}
		if i, err := strconv.Atoi(name); err == nil {
			if i >= 0 && i < len(obj.arr) {
				return obj.arr[i], nil
			}
			return opqUndefined, nil
		}
	case opqStr:
		switch name {
		case "length":
			return opqNumber(float64(len(UTF16Units(obj.s)))), nil
		case "search":
			return nat(func(this opqVal, a []opqVal) (opqVal, error) {
				re := arg(a, 0)
				if re.k != opqRegex {
					return opqUndefined, fmt.Errorf("opaque: search without regex")
				}
				loc := re.re.FindStringIndex(this.s)
				if loc == nil {
					return opqNumber(-1), nil
				}
				return opqNumber(float64(loc[0])), nil
			}), nil
		case "replace":
			return nat(func(this opqVal, a []opqVal) (opqVal, error) {
				pat, rep := arg(a, 0), opqToString(arg(a, 1))
				if pat.k == opqRegex {
					loc := pat.re.FindStringIndex(this.s)
					if loc == nil {
						return this, nil
					}
					return opqString(this.s[:loc[0]] + rep + this.s[loc[1]:]), nil
				}
				return opqString(strings.Replace(this.s, opqToString(pat), rep, 1)), nil
			}), nil
		case "match":
			return nat(func(this opqVal, a []opqVal) (opqVal, error) {
				re := arg(a, 0)
				if re.k != opqRegex {
					return opqUndefined, fmt.Errorf("opaque: match without regex")
				}
				m := re.re.FindString(this.s)
				if m == "" && !re.re.MatchString(this.s) {
					return opqVal{k: opqNull}, nil
				}
				return opqVal{k: opqArr, arr: []opqVal{opqString(m)}}, nil
			}), nil
		}
		if i, err := strconv.Atoi(name); err == nil {
			u := UTF16Units(obj.s)
			if i >= 0 && i < len(u) {
				return opqString(UTF16String(u[i : i+1])), nil
			}
			return opqUndefined, nil
		}
	case opqRegex:
		switch name {
		case "test":
			return nat(func(this opqVal, a []opqVal) (opqVal, error) {
				return opqBoolean(this.re.MatchString(opqToString(arg(a, 0)))), nil
			}), nil
		case "exec":
			return nat(func(this opqVal, a []opqVal) (opqVal, error) {
				s := opqToString(arg(a, 0))
				if !this.re.MatchString(s) {
					return opqVal{k: opqNull}, nil
				}
				return opqVal{k: opqArr, arr: []opqVal{opqString(this.re.FindString(s))}}, nil
			}), nil
		}
	case opqFunc:
		switch name {
		case "apply":
			return nat(func(this opqVal, a []opqVal) (opqVal, error) {
				list := arg(a, 1)
				return ev.call(this, arg(a, 0), list.arr)
			}), nil
		case "call":
			return nat(func(this opqVal, a []opqVal) (opqVal, error) {
				if len(a) == 0 {
					return ev.call(this, opqUndefined, nil)
				}
				return ev.call(this, a[0], a[1:])
			}), nil
		}
	case opqNum, opqBool:
		return opqUndefined, nil
	}
	return opqUndefined, fmt.Errorf("opaque: no member %q on kind %d", name, obj.k)
}

func (ev *opqEval) call(fn, this opqVal, args []opqVal) (opqVal, error) {
	if fn.k != opqFunc {
		return opqUndefined, fmt.Errorf("opaque: call of non-function")
	}
	if fn.nat != nil {
		return fn.nat(this, args)
	}
	env := &opqEnv{vars: map[string]opqVal{}, parent: ev.globals}
	for i, p := range fn.fn.params {
		v := opqUndefined
		if i < len(args) {
			v = args[i]
		}
		env.vars[p] = v
	}
	for _, st := range fn.fn.body {
		if st.op == "assign" && st.a.op == "id" {
			env.vars[st.a.name] = opqUndefined
		}
	}
	for _, st := range fn.fn.body {
		v, err := ev.eval(st, env)
		if err != nil {
			return opqUndefined, err
		}
		if st.isReturn {
			return v, nil
		}
	}
	return opqUndefined, nil
}

func (ev *opqEval) eval(n *opqNode, env *opqEnv) (opqVal, error) {
	switch n.op {
	case "lit":
		return n.val, nil
	case "id":
		if v, ok := env.get(n.name); ok {
			return v, nil
		}
		return opqUndefined, fmt.Errorf("opaque: unknown identifier %q", n.name)
	case "ret":
		return ev.eval(n.a, env)
	case "arr":
		out := make([]opqVal, len(n.args))
		for i, a := range n.args {
			v, err := ev.eval(a, env)
			if err != nil {
				return opqUndefined, err
			}
			out[i] = v
		}
		return opqVal{k: opqArr, arr: out}, nil
	case "obj":
		return opqVal{k: opqObj, obj: map[string]opqVal{}}, nil
	case "func":
		return opqVal{k: opqFunc, fn: n}, nil
	case "seq":
		if _, err := ev.eval(n.a, env); err != nil {
			return opqUndefined, err
		}
		return ev.eval(n.b, env)
	case "member", "index":
		obj, err := ev.eval(n.a, env)
		if err != nil {
			return opqUndefined, err
		}
		name := n.name
		if n.op == "index" {
			key, err := ev.eval(n.b, env)
			if err != nil {
				return opqUndefined, err
			}
			name = opqToString(key)
		}
		return ev.member(obj, name)
	case "call":
		var this opqVal
		var fn opqVal
		var err error
		if n.a.op == "member" || n.a.op == "index" {
			if this, err = ev.eval(n.a.a, env); err != nil {
				return opqUndefined, err
			}
			name := n.a.name
			if n.a.op == "index" {
				key, err := ev.eval(n.a.b, env)
				if err != nil {
					return opqUndefined, err
				}
				name = opqToString(key)
			}
			if fn, err = ev.member(this, name); err != nil {
				return opqUndefined, err
			}
		} else if fn, err = ev.eval(n.a, env); err != nil {
			return opqUndefined, err
		}
		args := make([]opqVal, len(n.args))
		for i, a := range n.args {
			if args[i], err = ev.eval(a, env); err != nil {
				return opqUndefined, err
			}
		}
		return ev.call(fn, this, args)
	case "assign":
		v, err := ev.eval(n.b, env)
		if err != nil {
			return opqUndefined, err
		}
		switch n.a.op {
		case "id":
			env.set(n.a.name, v)
		case "member":
			obj, err := ev.eval(n.a.a, env)
			if err != nil {
				return opqUndefined, err
			}
			if obj.k != opqObj {
				return opqUndefined, fmt.Errorf("opaque: assign to member of non-object")
			}
			obj.obj[n.a.name] = v
		default:
			return opqUndefined, fmt.Errorf("opaque: unsupported assignment target")
		}
		return v, nil
	case "cond":
		c, err := ev.eval(n.a, env)
		if err != nil {
			return opqUndefined, err
		}
		if opqTruthy(c) {
			return ev.eval(n.b, env)
		}
		return ev.eval(n.c, env)
	case "logical":
		l, err := ev.eval(n.a, env)
		if err != nil {
			return opqUndefined, err
		}
		if (n.name == "&&") != opqTruthy(l) {
			return l, nil
		}
		return ev.eval(n.b, env)
	case "unary":
		if n.name == "typeof" && n.a.op == "id" {
			if _, ok := env.get(n.a.name); !ok {
				return opqString("undefined"), nil
			}
		}
		v, err := ev.eval(n.a, env)
		if err != nil {
			return opqUndefined, err
		}
		switch n.name {
		case "!":
			return opqBoolean(!opqTruthy(v)), nil
		case "-":
			return opqNumber(-opqToNumber(v)), nil
		case "+":
			return opqNumber(opqToNumber(v)), nil
		case "~":
			return opqNumber(float64(^opqToInt32(v))), nil
		case "void":
			return opqUndefined, nil
		case "typeof":
			switch v.k {
			case opqUndef:
				return opqString("undefined"), nil
			case opqBool:
				return opqString("boolean"), nil
			case opqNum:
				return opqString("number"), nil
			case opqStr:
				return opqString("string"), nil
			case opqFunc:
				return opqString("function"), nil
			}
			return opqString("object"), nil
		}
	case "binary":
		l, err := ev.eval(n.a, env)
		if err != nil {
			return opqUndefined, err
		}
		r, err := ev.eval(n.b, env)
		if err != nil {
			return opqUndefined, err
		}
		return opqBinary(n.name, l, r)
	case "new":
		return opqUndefined, fmt.Errorf("opaque: new is not supported")
	}
	return opqUndefined, fmt.Errorf("opaque: node %q", n.op)
}

func opqBinary(op string, l, r opqVal) (opqVal, error) {
	switch op {
	case "+":
		if l.k == opqStr || r.k == opqStr || l.k == opqArr || r.k == opqArr {
			return opqString(opqToString(l) + opqToString(r)), nil
		}
		return opqNumber(opqToNumber(l) + opqToNumber(r)), nil
	case "-":
		return opqNumber(opqToNumber(l) - opqToNumber(r)), nil
	case "*":
		return opqNumber(opqToNumber(l) * opqToNumber(r)), nil
	case "/":
		return opqNumber(opqToNumber(l) / opqToNumber(r)), nil
	case "%":
		return opqNumber(math.Mod(opqToNumber(l), opqToNumber(r))), nil
	case "&":
		return opqNumber(float64(opqToInt32(l) & opqToInt32(r))), nil
	case "|":
		return opqNumber(float64(opqToInt32(l) | opqToInt32(r))), nil
	case "^":
		return opqNumber(float64(opqToInt32(l) ^ opqToInt32(r))), nil
	case "<<":
		return opqNumber(float64(opqToInt32(l) << (uint32(opqToInt32(r)) & 31))), nil
	case ">>":
		return opqNumber(float64(opqToInt32(l) >> (uint32(opqToInt32(r)) & 31))), nil
	case ">>>":
		return opqNumber(float64(uint32(opqToInt32(l)) >> (uint32(opqToInt32(r)) & 31))), nil
	case "===":
		return opqBoolean(opqStrictEq(l, r)), nil
	case "!==":
		return opqBoolean(!opqStrictEq(l, r)), nil
	case "==":
		return opqBoolean(opqLooseEq(l, r)), nil
	case "!=":
		return opqBoolean(!opqLooseEq(l, r)), nil
	case "<", ">", "<=", ">=":
		if l.k == opqStr && r.k == opqStr {
			c := strings.Compare(l.s, r.s)
			return opqBoolean(map[string]bool{"<": c < 0, ">": c > 0, "<=": c <= 0, ">=": c >= 0}[op]), nil
		}
		a, b := opqToNumber(l), opqToNumber(r)
		if math.IsNaN(a) || math.IsNaN(b) {
			return opqBoolean(false), nil
		}
		return opqBoolean(map[string]bool{"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[op]), nil
	}
	return opqUndefined, fmt.Errorf("opaque: operator %q", op)
}

// opqEvalWith evaluates one expression with the given names bound to fresh
// empty objects (the reader's own function, whose $-slots cache results).
func opqEvalWith(src string, objects []string) (opqVal, error) {
	toks, err := opqLex(src)
	if err != nil {
		return opqUndefined, err
	}
	p := &opqParser{toks: toks}
	n, err := p.expr()
	if err != nil {
		return opqUndefined, err
	}
	if p.peek().kind != "eof" {
		return opqUndefined, fmt.Errorf("opaque: trailing %q", p.peek().text)
	}
	ev := newOpqEval()
	env := &opqEnv{vars: map[string]opqVal{}, parent: ev.globals}
	for _, name := range objects {
		env.vars[name] = opqVal{k: opqObj, obj: map[string]opqVal{}}
	}
	return ev.eval(n, env)
}
