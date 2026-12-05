package main

import (
	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
)

// A fused scope write can finish its successful branch with another scope
// walk followed by throw, rather than the ordinary scope-write return. An
// unreachable return after that final throw makes the existing splice template
// express the branch. This is only an analysis form: no original execution or
// exception prefix changes, and every token must still tile afterwards.
func liveOpcodeCompleteAbruptSplice(source string) (string, bool) {
	wrapped := "(" + source + ")"
	program, err := parser.ParseFile(nil, "opcode-abrupt.js", wrapped, 0)
	if err != nil {
		return "", false
	}
	edits := []liveOpcodeSourceEdit{}
	var visit func(ast.Node)
	visit = func(node ast.Node) {
		if statement, ok := node.(*ast.IfStatement); ok {
			if block, ok := statement.Consequent.(*ast.BlockStatement); ok && len(block.List) > 0 {
				if _, abrupt := block.List[len(block.List)-1].(*ast.ThrowStatement); abrupt {
					position := int(block.RightBrace) - 1
					edits = append(edits, liveOpcodeSourceEdit{position, position, ";return"})
				}
			}
		}
		for _, child := range liveOpcodeChildren(node) {
			visit(child)
		}
	}
	visit(program)
	if len(edits) == 0 {
		return "", false
	}
	rewritten := liveOpcodeApplySourceEdits(wrapped, edits)
	return rewritten[1 : len(rewritten)-1], true
}
