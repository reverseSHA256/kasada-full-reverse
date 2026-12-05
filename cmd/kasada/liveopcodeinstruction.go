package main

import (
	"fmt"
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// A semantic instruction is independent of a p.js correspondence. New live
// operations and new reader combinations do not acquire fictitious p.js IDs.
// The complete body is retained by liveOpcodeEntry; source hashes identify its
// exact binding even where the concise semantic name is shared by other slots.
type liveOpcodeInstruction struct {
	Name            string   `json:"name"`
	Basis           string   `json:"basis"`
	OriginalSHA256  string   `json:"original_source_sha256"`
	CanonicalSHA256 string   `json:"canonical_source_sha256"`
	Operations      []string `json:"ordered_operations"`
	Readers         []string `json:"primitive_readers,omitempty"`
	StringLiterals  []string `json:"string_literals,omitempty"`
}

func liveOpcodeInstructionMapping(original, canonical string, description vm.LiveHandlerDescription) *liveOpcodeInstruction {
	if len(description.Operations) == 0 || description.SHA256 != digest([]byte(original)) {
		return nil
	}
	program, err := parser.ParseFile(nil, "opcode-instruction.js", "("+canonical+")", 0)
	if err != nil {
		return nil
	}
	name := strings.Join(description.Operations, ";")
	if len(description.Readers) > 0 {
		name += "(" + strings.Join(description.Readers, ",") + ")"
	}
	instruction := &liveOpcodeInstruction{
		Name: name, Basis: "exact original source bound to established Go instruction semantics; p.js association is a separate field",
		OriginalSHA256: description.SHA256, CanonicalSHA256: digest([]byte(canonical)),
		Operations: append([]string(nil), description.Operations...), Readers: append([]string(nil), description.Readers...),
	}
	var visit func(ast.Node)
	visit = func(node ast.Node) {
		if literal, ok := node.(*ast.StringLiteral); ok {
			// goja also represents unquoted object property names as this AST
			// node type. Those are record keys, not quoted literal data.
			if strings.HasPrefix(literal.Literal, "\"") || strings.HasPrefix(literal.Literal, "'") {
				instruction.StringLiterals = append(instruction.StringLiterals, literal.Value.String())
			}
		}
		for _, child := range liveOpcodeChildren(node) {
			visit(child)
		}
	}
	visit(program)
	// Literal keys/prefixes distinguish instructions that would otherwise have
	// the same short operation name. Keep the entire literal, not a digest or
	// a misleading interpretation of executable-looking text.
	if len(instruction.StringLiterals) > 0 {
		parts := []string{}
		for _, literal := range instruction.StringLiterals {
			parts = append(parts, fmt.Sprintf("%q", literal))
		}
		instruction.Name += " literals=[" + strings.Join(parts, ",") + "]"
	}
	return instruction
}
