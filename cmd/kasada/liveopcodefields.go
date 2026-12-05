package main

import (
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
)

// Object keys and lexical bindings occupy different namespaces. A key can
// have the same spelling as a parameter without referring to that parameter.
// Source positions let the tokenizer retain this distinction without ever
// evaluating the handler. Computed keys remain ordinary expressions.
func liveOpcodePropertyKeys(source string) map[int]bool {
	program, err := parser.ParseFile(nil, "opcode-fields.js", "("+source+")", 0)
	if err != nil {
		return nil
	}
	keys := map[int]bool{}
	var visit func(ast.Node)
	visit = func(node ast.Node) {
		if property, ok := node.(*ast.PropertyKeyed); ok && !property.Computed {
			switch key := property.Key.(type) {
			case *ast.Identifier:
				// AST positions are one-based and the wrapper adds one byte.
				keys[int(key.Idx0())-2] = true
			case *ast.StringLiteral:
				// goja represents an unquoted object key as StringLiteral too.
				// Quoted keys retain their literal spelling and value.
				if len(key.Literal) > 0 && key.Literal[0] != '\'' && key.Literal[0] != '"' {
					keys[int(key.Idx0())-2] = true
				}
			}
		}
		for _, child := range liveOpcodeChildren(node) {
			visit(child)
		}
	}
	visit(program)
	return keys
}

// Public intrinsic names are observable operations, not renamed VM fields.
// In particular apply/call, push/pop, get/set and name/length must never become
// interchangeable merely because each is the first property in a handler.
var liveOpcodeFixedProperties = map[string]bool{
	"apply": true, "call": true, "bind": true, "slice": true, "unshift": true,
	"push": true, "pop": true, "get": true, "set": true, "has": true,
	"length": true, "name": true, "value": true, "defineProperty": true,
	"from": true, "reverse": true, "prototype": true, "constructor": true,
}
