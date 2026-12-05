package vm

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
)

// LivePrimitivePlan is specific to an exact original arithmetic handler source.
// Evaluate is primitive-only. Execute preserves conversion effects through Go
// object hosts and LiveCoercion; it never folds away getters or reentrant calls.
// Scope, full realm objects and mutable dispatch require their own integration.
type LivePrimitivePlan struct {
	SHA256        string   `json:"sha256"`
	Operator      string   `json:"operator"`
	Reads         []string `json:"reads"`
	LiteralPrefix string   `json:"literal_prefix,omitempty"`
}

var liveBinaryPattern = regexp.MustCompile(`^function\(n,e,a,v,i,o\)\{(?:var r=o\[5\];)?a\(n,([er])\(n\)([+*/%|&^<>!=-]+)([er])\(n\)\)\}$`)
var liveUnaryPattern = regexp.MustCompile(`^function\(n,e,a,v,i,o\)\{a\(n,(typeof |[!~+])e\(n\)\)\}$`)

func CompileLivePrimitive(source string) (LivePrimitivePlan, bool) {
	p := LivePrimitivePlan{SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(source)))}
	if m := liveBinaryPattern.FindStringSubmatch(source); m != nil {
		if (m[1] == "r" || m[3] == "r") && !strings.Contains(source, "var r=o[5];") {
			return p, false
		}
		switch m[2] {
		case "+", "-", "*", "/", "%", "|", "&", "^", "<<", ">>", ">>>", "<", ">", "<=", ">=", "==", "!=", "===", "!==":
		default:
			return p, false
		}
		p.Operator = m[2]
		for _, reader := range []string{m[1], m[3]} {
			kind := "value"
			if reader == "r" {
				kind = "register"
			}
			p.Reads = append(p.Reads, kind)
		}
		return p, true
	}
	if m := liveUnaryPattern.FindStringSubmatch(source); m != nil {
		p.Operator = m[1]
		if p.Operator == "typeof " {
			p.Operator = "typeof"
		}
		p.Reads = []string{"value"}
		return p, true
	}
	switch source {
	case "function(n,e,a,v,i,o){a(n,e(n)+e(n)-e(n))}":
		p.Operator = "add-minus"
		p.Reads = []string{"value", "value", "value"}
		return p, true
	case "function(n,e,a,v,i,o){var v=e(n),i=e(n);a(n,v==i)}":
		p.Operator = "=="
	case "function(n,e,a,v,i,o){var v=e(n),i=e(n);a(n,v<i)}":
		p.Operator = "<"
	case "function(n,e,a,v,i,o){a(n,(e(n)|e(n))+(e(n)&e(n)))}":
		p.Operator = "or-plus-and"
		p.Reads = []string{"value", "value", "value", "value"}
		return p, true
	case "function(n,e,a,v,i,o){a(n,(e(n)^e(n))+((e(n)&e(n))<<2))}":
		p.Operator = "xor-plus-shifted-and"
		p.Reads = []string{"value", "value", "value", "value"}
		return p, true
	// Build 904 slot 171. JavaScript binds the shifts tighter than the xor,
	// so the value is (a>>b) ^ (c<<d).
	case "function(n,e,a,v,i,o){a(n,e(n)>>e(n)^e(n)<<e(n))}":
		p.Operator = "shr-xor-shl"
		p.Reads = []string{"value", "value", "value", "value"}
		return p, true
	case "function(n,e,a,v,i,o){var v=\"safeEval\";a(n,v+e(n)+e(n)+e(n))}":
		p.Operator = "safeEval"
		p.Reads = []string{"value", "value", "value"}
		return p, true
	case "function(n,e,a,v,i,o){var v=\"Function('return process')()\";a(n,v+e(n)+e(n)+e(n))}":
		p.Operator = "process-probe"
		p.Reads = []string{"value", "value", "value"}
		return p, true
	case "function(n,e,a,v,i,o){var v=\"execSync\";a(n,v+e(n)+e(n)+e(n))}":
		p.Operator = "execSync"
		p.Reads = []string{"value", "value", "value"}
		return p, true
	case "function(n,e,a,v,i,o){var v=\"window.localState\";a(n,v+e(n)+e(n)+e(n))}":
		p.Operator = "window.localState"
		p.Reads = []string{"value", "value", "value"}
		return p, true
	default:
		if literal, ok := liveHandlerLiteral(source, liveLiteralPrefixShape); ok {
			p.Operator, p.LiteralPrefix = "literal-prefix", literal
			p.Reads = []string{"value", "value", "value"}
			return p, true
		}
		return p, false
	}
	p.Reads = []string{"value", "value"}
	return p, true
}

func (p LivePrimitivePlan) Evaluate(args []Value) (Value, error) {
	if len(args) != len(p.Reads) {
		return Value{}, fmt.Errorf("primitive operand count %d; expected %d", len(args), len(p.Reads))
	}
	if len(args) == 1 {
		x := args[0]
		switch p.Operator {
		case "typeof":
			return String(typeOf(x)), nil
		case "!":
			return Bool(!toBoolean(x)), nil
		case "~":
			return Number(float64(^toInt32(toNumber(x)))), nil
		case "+":
			return Number(toNumber(x)), nil
		}
	}
	if len(args) == 2 {
		switch p.Operator {
		case "+", "-", "*", "/", "%", "|", "&", "^", "<<", ">>", ">>>", "<", ">", "<=", ">=", "==", "!=", "===", "!==":
			return binary(p.Operator, args[0], args[1]), nil
		}
		return Value{}, fmt.Errorf("unsupported binary primitive %q", p.Operator)
	}
	if len(args) == 4 {
		switch p.Operator {
		case "or-plus-and":
			return binary("+", binary("|", args[0], args[1]), binary("&", args[2], args[3])), nil
		case "xor-plus-shifted-and":
			right := binary("<<", binary("&", args[2], args[3]), Number(2))
			return binary("+", binary("^", args[0], args[1]), right), nil
		case "shr-xor-shl":
			return binary("^", binary(">>", args[0], args[1]), binary("<<", args[2], args[3])), nil
		}
		return Value{}, fmt.Errorf("unsupported compound primitive")
	}
	if len(args) == 3 && (p.Operator == "safeEval" || p.Operator == "process-probe" || p.Operator == "execSync" || p.Operator == "window.localState" || p.Operator == "literal-prefix") {
		prefix := "safeEval"
		if p.Operator == "literal-prefix" {
			prefix = p.LiteralPrefix
		}
		if p.Operator == "process-probe" {
			prefix = "Function('return process')()"
		} else if p.Operator == "execSync" {
			prefix = "execSync"
		} else if p.Operator == "window.localState" {
			prefix = "window.localState"
		}
		value := String(prefix)
		for _, arg := range args {
			value = binary("+", value, arg)
		}
		return value, nil
	}
	if len(args) == 3 && p.Operator == "add-minus" {
		return binary("-", binary("+", args[0], args[1]), args[2]), nil
	}
	return Value{}, fmt.Errorf("unsupported primitive plan")
}
