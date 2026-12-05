package main

// Counted-loop specialization happens before placeholder normalization, while
// counter and scope locals still have distinct identities. It is an analysis
// normal form; original handler text and runtime execution are unchanged.

import (
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
	"github.com/dop251/goja/token"
)

type liveOpcodeSourceEdit struct {
	start, end int
	text       string
}

func liveOpcodeChildren(node ast.Node) []ast.Node {
	result := []ast.Node{}
	var collect func(reflect.Value)
	collect = func(value reflect.Value) {
		if !value.IsValid() || (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface || value.Kind() == reflect.Slice) && value.IsNil() {
			return
		}
		if value.CanInterface() {
			if child, ok := value.Interface().(ast.Node); ok {
				result = append(result, child)
				return
			}
		}
		switch value.Kind() {
		case reflect.Interface:
			collect(value.Elem())
		case reflect.Slice:
			for i := 0; i < value.Len(); i++ {
				collect(value.Index(i))
			}
		}
	}
	value := reflect.ValueOf(node)
	if value.Kind() != reflect.Pointer || value.IsNil() {
		return result
	}
	value = value.Elem()
	if value.Kind() != reflect.Struct {
		return result
	}
	for i := 0; i < value.NumField(); i++ {
		// Parser metadata duplicates declarations already inside the body.
		if value.Type().Field(i).Name == "DeclarationList" {
			continue
		}
		collect(value.Field(i))
	}
	return result
}

func liveOpcodeNodeBounds(source string, node ast.Node) (int, int) {
	start, end := int(node.Idx0())-1, int(node.Idx1())-1
	// goja's expression spans omit grouping parentheses. A whole expression
	// statement owns those trailing delimiters; leaving them behind makes the
	// specialized statement malformed when a guarded group is removed.
	if _, statement := node.(*ast.ExpressionStatement); statement {
		for end < len(source) && source[end] == ')' {
			end++
		}
	}
	return start, end
}

func liveOpcodeNodeText(source string, node ast.Node) string {
	start, end := liveOpcodeNodeBounds(source, node)
	if start < 0 || end < start || end > len(source) {
		return ""
	}
	return source[start:end]
}

func liveOpcodeApplySourceEdits(source string, edits []liveOpcodeSourceEdit) string {
	sort.Slice(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	for _, edit := range edits {
		source = source[:edit.start] + edit.text + source[edit.end:]
	}
	return source
}

func liveOpcodeCounterPredicate(expression ast.Expression, counter string, iteration int) (bool, bool) {
	comparison, ok := expression.(*ast.BinaryExpression)
	if !ok || comparison.Operator != token.STRICT_EQUAL {
		return false, false
	}
	identifier, ok := comparison.Left.(*ast.Identifier)
	literal, number := comparison.Right.(*ast.NumberLiteral)
	if !ok || !number || identifier.Name.String() != counter {
		return false, false
	}
	value, err := strconv.Atoi(literal.Literal)
	if err != nil {
		return false, false
	}
	return iteration == value, true
}

func liveOpcodeSpecializeCounter(source string, node ast.Node, counter string, iteration int, ignored bool) string {
	switch expression := node.(type) {
	case *ast.ExpressionStatement:
		return liveOpcodeSpecializeCounter(source, expression.Expression, counter, iteration, true)
	case *ast.SequenceExpression:
		parts := []string{}
		for i, item := range expression.Sequence {
			part := liveOpcodeSpecializeCounter(source, item, counter, iteration, ignored || i < len(expression.Sequence)-1)
			if part != "" {
				parts = append(parts, part)
			}
		}
		joined := strings.Join(parts, ",")
		if !ignored && len(parts) > 1 {
			return "(" + joined + ")"
		}
		return joined
	case *ast.BinaryExpression:
		if expression.Operator == token.LOGICAL_AND {
			if take, known := liveOpcodeCounterPredicate(expression.Left, counter, iteration); known {
				if take {
					return liveOpcodeSpecializeCounter(source, expression.Right, counter, iteration, ignored)
				}
				if ignored {
					return ""
				}
				return "!1"
			}
		}
	case *ast.ConditionalExpression:
		if take, known := liveOpcodeCounterPredicate(expression.Test, counter, iteration); known {
			branch := expression.Alternate
			if take {
				branch = expression.Consequent
			}
			return liveOpcodeSpecializeCounter(source, branch, counter, iteration, ignored)
		}
	}
	start, _ := liveOpcodeNodeBounds(source, node)
	raw := liveOpcodeNodeText(source, node)
	edits := []liveOpcodeSourceEdit{}
	for _, child := range liveOpcodeChildren(node) {
		childStart, childEnd := liveOpcodeNodeBounds(source, child)
		from, to := childStart-start, childEnd-start
		if from < 0 || to > len(raw) || to < from {
			continue
		}
		replacement := liveOpcodeSpecializeCounter(source, child, counter, iteration, false)
		if replacement != raw[from:to] {
			edits = append(edits, liveOpcodeSourceEdit{from, to, replacement})
		}
	}
	return liveOpcodeApplySourceEdits(raw, edits)
}

// A counter may be used only by the two source-observed guard idioms. Writes,
// other reads, nested functions and counter use after the loop fail closed.
func liveOpcodeCounterUses(body ast.Node, counter string) (int, bool) {
	guards := 0
	valid := true
	var visit func(ast.Node, ast.Node, ast.Node)
	visit = func(node, parent, grandparent ast.Node) {
		switch n := node.(type) {
		case *ast.FunctionLiteral, *ast.ArrowFunctionLiteral:
			valid = false
			return
		case *ast.Identifier:
			if n.Name.String() == counter {
				comparison, ok := parent.(*ast.BinaryExpression)
				if !ok {
					valid = false
					return
				}
				if _, known := liveOpcodeCounterPredicate(comparison, counter, 0); !known {
					valid = false
					return
				}
				switch outer := grandparent.(type) {
				case *ast.BinaryExpression:
					valid = valid && outer.Operator == token.LOGICAL_AND && outer.Left == comparison
				case *ast.ConditionalExpression:
					valid = valid && outer.Test == comparison
				default:
					valid = false
				}
				guards++
			}
		}
		for _, child := range liveOpcodeChildren(node) {
			visit(child, node, parent)
		}
	}
	visit(body, nil, nil)
	return guards, valid
}

func liveOpcodeExpandGuardedRepeat(source string) (string, int, bool) {
	wrapped := "(" + source + ")"
	program, err := parser.ParseFile(nil, "opcode-repeat.js", wrapped, 0)
	if err != nil || len(program.Body) != 1 {
		return "", 0, false
	}
	statement, ok := program.Body[0].(*ast.ExpressionStatement)
	if !ok {
		return "", 0, false
	}
	function, ok := statement.Expression.(*ast.FunctionLiteral)
	if !ok {
		return "", 0, false
	}
	var found *ast.ForStatement
	var covered ast.Node
	var counter string
	var count int
	var hoists []*ast.Binding
	var find func(ast.Node, ast.Node)
	find = func(node, parent ast.Node) {
		if found != nil {
			return
		}
		if loop, ok := node.(*ast.ForStatement); ok {
			init, initOK := loop.Initializer.(*ast.ForLoopInitializerVarDeclList)
			test, testOK := loop.Test.(*ast.BinaryExpression)
			update, updateOK := loop.Update.(*ast.UnaryExpression)
			if initOK && testOK && updateOK && len(init.List) > 0 && test.Operator == token.LESS && update.Operator == token.INCREMENT {
				last := init.List[len(init.List)-1]
				name, nameOK := last.Target.(*ast.Identifier)
				zero, zeroOK := last.Initializer.(*ast.NumberLiteral)
				left, leftOK := test.Left.(*ast.Identifier)
				right, rightOK := test.Right.(*ast.NumberLiteral)
				increment, incrementOK := update.Operand.(*ast.Identifier)
				if nameOK && zeroOK && leftOK && rightOK && incrementOK && zero.Literal == "0" && name.Name == left.Name && name.Name == increment.Name {
					n, err := strconv.Atoi(right.Literal)
					guards, valid := liveOpcodeCounterUses(loop.Body, name.Name.String())
					if err == nil && n >= 1 && n <= 16 && valid && guards > 0 {
						found, covered, counter, count, hoists = loop, loop, name.Name.String(), n, init.List[:len(init.List)-1]
						if label, labelled := parent.(*ast.LabelledStatement); labelled {
							covered = label
						}
						return
					}
				}
			}
		}
		for _, child := range liveOpcodeChildren(node) {
			find(child, node)
		}
	}
	find(function.Body, nil)
	if found == nil {
		return "", 0, false
	}
	// Hoisted initializers still run once. A reference to the discarded counter
	// there (including a captured reference) would make specialization unsafe.
	for _, binding := range hoists {
		uses, safe := liveOpcodeCounterUses(binding, counter)
		if !safe || uses != 0 {
			return "", 0, false
		}
	}
	// The discarded counter cannot remain observable elsewhere in this handler.
	outside := false
	var scan func(ast.Node)
	scan = func(node ast.Node) {
		if node == covered {
			return
		}
		if name, ok := node.(*ast.Identifier); ok && name.Name.String() == counter {
			outside = true
		}
		for _, child := range liveOpcodeChildren(node) {
			scan(child)
		}
	}
	scan(function.Body)
	if outside {
		return "", 0, false
	}
	parts := []string{}
	if len(hoists) > 0 {
		initializers := []string{}
		for _, binding := range hoists {
			initializers = append(initializers, liveOpcodeNodeText(wrapped, binding))
		}
		parts = append(parts, "var "+strings.Join(initializers, ","))
	}
	for iteration := 0; iteration < count; iteration++ {
		body := liveOpcodeSpecializeCounter(wrapped, found.Body, counter, iteration, false)
		if _, block := found.Body.(*ast.BlockStatement); block {
			body = body[1 : len(body)-1]
		}
		parts = append(parts, body)
	}
	start, end := int(covered.Idx0())-1, int(covered.Idx1())-1
	result := wrapped[:start] + strings.Join(parts, ";") + wrapped[end:]
	return result[1 : len(result)-1], count, true
}
