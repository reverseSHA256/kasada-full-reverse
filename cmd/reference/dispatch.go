package main

import (
	"fmt"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// dispatchTrap returns the exact source of the Proxy handler that guards the
// original dispatch array (the expression after the handler array in
// `u=new Proxy([...],TRAP)`), and the sentinel `v` it compares keys with.
// In p.js `v` is `typeof c[M]` with c="length" and M=window.Promise; the
// harness evaluates that same expression with the harness Promise.
func dispatchTrap(src string, image *vm.Image) (trap, sentinel string, err error) {
	for _, decl := range []string{`var c="length";`, `var M=O.Promise;`, `var v=typeof c[M];`} {
		if !strings.Contains(src, decl) {
			return "", "", fmt.Errorf("dispatch sentinel declaration %q not found", decl)
		}
	}
	anchor := strings.Index(src, "u=new Proxy([")
	if anchor < 0 {
		return "", "", fmt.Errorf("dispatch Proxy not found")
	}
	last := image.Handlers[len(image.Handlers)-1].Source
	at := strings.Index(src[anchor:], last)
	if at < 0 {
		return "", "", fmt.Errorf("last handler not found after dispatch anchor")
	}
	p := anchor + at + len(last)
	if !strings.HasPrefix(src[p:], "],(") {
		return "", "", fmt.Errorf("unexpected text after handler array: %.10q", src[p:])
	}
	start := p + 2
	depth := 0
	for i := start; i < len(src); i++ {
		switch c := src[i]; c {
		case '\'', '"':
			for i++; i < len(src) && src[i] != c; i++ {
				if src[i] == '\\' {
					i++
				}
			}
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
			if depth == 0 && c == ')' {
				// (function(){...}) must be followed by its call "()".
				if !strings.HasPrefix(src[i+1:], "())") {
					return "", "", fmt.Errorf("trap is not an immediately invoked function")
				}
				return src[start : i+3], `(function(c,M){return typeof c[M]})("length",M)`, nil
			}
		}
	}
	return "", "", fmt.Errorf("unbalanced dispatch trap")
}

// regeneratorRuntime returns the exact expression p.js assigns to W (the
// bundled Babel regenerator-runtime), which op71 loads as i[1][1].
func regeneratorRuntime(src string) (string, error) {
	start := strings.Index(src, "var W=")
	end := strings.Index(src, "function U(")
	if start < 0 || end < start || strings.Count(src, "var W=") != 1 {
		return "", fmt.Errorf("regenerator runtime assignment not found")
	}
	expr := strings.TrimSpace(src[start+len("var W=") : end])
	if !strings.HasSuffix(expr, ";") || !strings.Contains(expr, "regenerator-runtime") {
		return "", fmt.Errorf("unexpected regenerator runtime text")
	}
	return "(" + strings.TrimSuffix(expr, ";") + ")", nil
}
