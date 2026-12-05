package vm

// VM record names rotate independently of the operations. This module binds
// their correspondence using complete original helper/handler templates. It
// never evaluates JavaScript and never renames lexical bindings or literals.

import (
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/parser"
)

type LiveVMLayout struct {
	canonical map[string]string
	original  map[string]string
	// Lexical (parameter/local) renames, delivery name -> canonical name and
	// back. Empty before the 2026-11-17 rotation (§11.116): since then every
	// handler head is e.g. function(n,e,a,v,i,r) instead of (n,e,a,v,i,o).
	lexCanonical map[string]string
	lexOriginal  map[string]string
}

// liveLayoutHead is the canonical handler parameter list every handler
// template in this package is written against.
var liveLayoutHead = []string{"n", "e", "a", "v", "i", "o"}

var liveLayoutHeadShape = regexp.MustCompile(`^function\(([A-Za-z_$]),([A-Za-z_$]),([A-Za-z_$]),([A-Za-z_$]),([A-Za-z_$]),([A-Za-z_$])\)\{`)

// Scaffold helpers are found by shape, not name: since the 2026-11-17 rotation
// (§11.116) the minifier renames them per serve (h -> D, D -> U, ...).
var liveLayoutHelperShapes = func() [3]*regexp.Regexp {
	const id = `[A-Za-z0-9_$]+`
	return [3]*regexp.Regexp{
		regexp.MustCompile(`function (` + id + `)\(\)\{var ` + id + `=\[1,\{`),
		regexp.MustCompile(`function (` + id + `)\(` + id + `,` + id + `\)\{while\(true\)\{var ` + id + `=` + id + `\.` + id + `\[1\];if\(!` + id + `\)\{throw `),
		regexp.MustCompile(`function (` + id + `)\(` + id + `,` + id + `\)\{var ` + id + `=` + id + `\(` + id + `\);` + id + `\.` + id + `=\{` + id + `:` + id + `\};`),
	}
}()

func liveLayoutLexName(text string) bool {
	if len(text) != 1 {
		return false
	}
	c := text[0]
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// liveLayoutAlpha renames a's one-character lexical identifiers (never
// properties, literals or longer names) to b's under one consistent bijection,
// so a helper whose own name, free names and locals were re-minified compares
// equal to its canonical template. Any other difference is left in place for
// liveLayoutCorrespondence to refuse.
func liveLayoutAlpha(a, b []liveLayoutLexeme) []liveLayoutLexeme {
	if len(a) != len(b) {
		return a
	}
	forward, back := map[string]string{}, map[string]string{}
	out := make([]liveLayoutLexeme, len(a))
	copy(out, a)
	for i := range a {
		l, r := a[i], b[i]
		if l.property || r.property || !liveLayoutLexName(l.text) || !liveLayoutLexName(r.text) {
			continue
		}
		to, seen := forward[l.text]
		from, taken := back[r.text]
		if seen && to != r.text || taken && from != l.text {
			return a
		}
		forward[l.text], back[r.text] = r.text, l.text
		out[i].text = r.text
	}
	return out
}

// liveLayoutHeadRenames reads the one parameter list all handlers share and
// returns the permutation that turns it into liveLayoutHead. A parameter that
// took a canonical local's name gives its own name back to that local (the
// rotated head (n,e,a,v,i,r) swaps o and r).
func liveLayoutHeadRenames(handlers []string) (map[string]string, error) {
	var head []string
	for _, handler := range handlers {
		m := liveLayoutHeadShape.FindStringSubmatch(handler)
		if m == nil {
			return nil, fmt.Errorf("layout handler head not recognised")
		}
		if head == nil {
			head = m[1:]
		} else if !reflect.DeepEqual(head, m[1:]) {
			return nil, fmt.Errorf("layout handlers disagree on their parameter list")
		}
	}
	renames := map[string]string{}
	if head == nil {
		return renames, nil
	}
	actual, canonical := map[string]bool{}, map[string]bool{}
	for i, name := range head {
		if actual[name] {
			return nil, fmt.Errorf("layout handler head repeats a parameter")
		}
		actual[name], canonical[liveLayoutHead[i]] = true, true
		if name != liveLayoutHead[i] {
			renames[name] = liveLayoutHead[i]
		}
	}
	var freed, displaced []string
	for i, name := range head {
		if !canonical[name] {
			freed = append(freed, name)
		}
		if !actual[liveLayoutHead[i]] {
			displaced = append(displaced, liveLayoutHead[i])
		}
	}
	for i, name := range displaced {
		renames[name] = freed[i]
	}
	return renames, nil
}

// liveLayoutLexBijection is liveLayoutAlpha's map: a's one-character lexical
// names -> b's, or false when the two differ in length or need two targets.
func liveLayoutLexBijection(a, b []liveLayoutLexeme) (map[string]string, bool) {
	if len(a) != len(b) {
		return nil, false
	}
	forward, back := map[string]string{}, map[string]string{}
	for i := range a {
		l, r := a[i], b[i]
		if l.property || r.property || !liveLayoutLexName(l.text) || !liveLayoutLexName(r.text) {
			continue
		}
		to, seen := forward[l.text]
		from, taken := back[r.text]
		if seen && to != r.text || taken && from != l.text {
			return nil, false
		}
		forward[l.text], back[r.text] = r.text, l.text
	}
	return forward, true
}

// liveLayoutLocalRenames widens the head permutation to every local. The
// minifier hands out names by slot, so one delivery uses one permutation of
// the name alphabet in all handlers (2026-11-17: o<->r and d->f->p->d). The
// closure handler declares all 18 names any handler uses, so it is the anchor.
// raw are the delivery's own lexemes; head is liveLayoutHeadRenames' answer.
func liveLayoutLocalRenames(raw [][]liveLayoutLexeme, head, bindings map[string]string) (map[string]string, error) {
	const open = "function(n,e,a,v,i,o){"
	found := map[string]string(nil)
	for _, canonical := range []string{
		open + liveClosureSource + "}",
		open + liveClosureSource + ",n.R[0]=e(n)}",
		open + "var r;n.R[0]=e(n);var " + liveClosureSource[len("var r,"):] + "}",
	} {
		b, _ := liveLayoutLexemes(canonical)
		for _, a := range raw {
			renames, ok := liveLayoutLexBijection(a, b)
			if !ok {
				continue
			}
			if _, ok := liveLayoutCorrespondence(liveLayoutLexRename(a, renames), b, bindings); !ok {
				continue
			}
			for from, to := range renames {
				if found != nil && found[from] != to {
					return nil, fmt.Errorf("layout closure anchors disagree on local names")
				}
			}
			found = renames
		}
	}
	if found == nil {
		return head, nil
	}
	renames := map[string]string{}
	for from, to := range found {
		if from != to {
			renames[from] = to
		}
	}
	for from, to := range head {
		if renames[from] != to {
			return nil, fmt.Errorf("layout closure anchor contradicts the handler head")
		}
	}
	return renames, nil
}

func liveLayoutLexRename(tokens []liveLayoutLexeme, renames map[string]string) []liveLayoutLexeme {
	if len(renames) == 0 {
		return tokens
	}
	out := make([]liveLayoutLexeme, len(tokens))
	copy(out, tokens)
	for i, token := range out {
		if to, ok := renames[token.text]; ok && !token.property {
			out[i].text = to
		}
	}
	return out
}

const liveLayoutH = `function h(){var e=[1,{_:s,T:null,v:[],R:[0],O:void 0},void 0];return{R:e,U:void 0};}`
const liveLayoutD = `function D(e,n){while(true){var r=e.R[1];if(!r){throw n}if(r.S){e.U={$:n};e.R[0]=r.S;return}e.R=r.R}}`
const liveLayoutJ = `function j(e,n){var r=f(e);r.g={$:n};r.j=void 0;r.p=void 0;if(r.y){e.R[0]=r.y}else{e.R=r.R;e.R[2]=n}}`
const liveLayoutSave = `function(n,e,a,v,i,o){var i=e(n),o=v(n);o.v[i]={a:o.g,o:o.j,i:o.p},o.g=void 0,o.j=void 0,o.p=void 0}`

type liveLayoutLexeme struct {
	text     string
	property bool
	start    int
	end      int
}

var liveLayoutLex = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[A-Za-z_$][A-Za-z0-9_$]*|[0-9]+(?:\.[0-9]+)?|[^A-Za-z0-9_$\s]|\s+`)

func liveLayoutChildren(node ast.Node) []ast.Node {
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
	if value.Kind() != reflect.Pointer || value.IsNil() || value.Elem().Kind() != reflect.Struct {
		return result
	}
	value = value.Elem()
	for i := 0; i < value.NumField(); i++ {
		if value.Type().Field(i).Name != "DeclarationList" {
			collect(value.Field(i))
		}
	}
	return result
}

func liveLayoutLexemes(source string) ([]liveLayoutLexeme, error) {
	program, err := parser.ParseFile(nil, "vm-layout.js", "("+source+")", 0)
	if err != nil {
		return nil, err
	}
	properties := map[int]bool{}
	var visit func(ast.Node)
	visit = func(node ast.Node) {
		switch n := node.(type) {
		case *ast.DotExpression:
			properties[int(n.Identifier.Idx0())-2] = true
		case *ast.PropertyKeyed:
			if !n.Computed {
				switch key := n.Key.(type) {
				case *ast.Identifier:
					properties[int(key.Idx0())-2] = true
				case *ast.StringLiteral:
					if len(key.Literal) > 0 && key.Literal[0] != '\'' && key.Literal[0] != '"' {
						properties[int(key.Idx0())-2] = true
					}
				}
			}
		}
		for _, child := range liveLayoutChildren(node) {
			visit(child)
		}
	}
	visit(program)
	result := []liveLayoutLexeme{}
	for _, span := range liveLayoutLex.FindAllStringIndex(source, -1) {
		word := source[span[0]:span[1]]
		if strings.TrimSpace(word) != "" {
			result = append(result, liveLayoutLexeme{word, properties[span[0]], span[0], span[1]})
		}
	}
	return result, nil
}

func liveLayoutCorrespondence(a, b []liveLayoutLexeme, existing map[string]string) (map[string]string, bool) {
	if len(a) != len(b) {
		return nil, false
	}
	bindings, inverse := map[string]string{}, map[string]string{}
	for from, to := range existing {
		bindings[from], inverse[to] = to, from
	}
	for i, left := range a {
		right := b[i]
		if left.property != right.property {
			return nil, false
		}
		// The observed VM record fields are single identifiers. Intrinsics,
		// strings, computed keys and all other syntax must agree literally.
		if !left.property || len(left.text) != 1 || len(right.text) != 1 {
			if left.text != right.text {
				return nil, false
			}
			continue
		}
		if to, ok := bindings[left.text]; ok && to != right.text {
			return nil, false
		}
		if from, ok := inverse[right.text]; ok && from != left.text {
			return nil, false
		}
		bindings[left.text], inverse[right.text] = right.text, left.text
	}
	return bindings, true
}

func liveLayoutHelper(source, name string) (string, error) {
	start := strings.Index(source, "function "+name+"(")
	if start < 0 {
		return "", fmt.Errorf("layout helper %s absent", name)
	}
	open := strings.IndexByte(source[start:], '{')
	if open < 0 {
		return "", fmt.Errorf("layout helper %s has no body", name)
	}
	depth, quote := 0, byte(0)
	for i := start + open; i < len(source); i++ {
		c := source[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return source[start : i+1], nil
			}
		}
	}
	return "", fmt.Errorf("layout helper %s is unbalanced", name)
}

// DeriveLiveVMLayout requires the exact h/D/j scaffold, a whole apply handler
// and a whole save-try handler. Only record identifiers may vary. Unknown
// scaffold changes fail closed rather than being assigned a guessed role.
func DeriveLiveVMLayout(source string, handlers []string) (*LiveVMLayout, error) {
	bindings := map[string]string{}
	for i, anchor := range []struct{ name, canonical string }{{"h", liveLayoutH}, {"D", liveLayoutD}, {"j", liveLayoutJ}} {
		found := liveLayoutHelperShapes[i].FindStringSubmatch(source)
		if found == nil {
			return nil, fmt.Errorf("layout helper %s absent", anchor.name)
		}
		original, err := liveLayoutHelper(source, found[1])
		if err != nil {
			return nil, err
		}
		a, err := liveLayoutLexemes(original)
		if err != nil {
			return nil, err
		}
		b, _ := liveLayoutLexemes(anchor.canonical)
		var ok bool
		if bindings, ok = liveLayoutCorrespondence(liveLayoutAlpha(a, b), b, bindings); !ok {
			return nil, fmt.Errorf("layout helper %s differs beyond record names", anchor.name)
		}
	}
	lexical, err := liveLayoutHeadRenames(handlers)
	if err != nil {
		return nil, err
	}
	tokens := make([][]liveLayoutLexeme, len(handlers))
	for i, handler := range handlers {
		tokens[i], err = liveLayoutLexemes(handler)
		if err != nil {
			return nil, err
		}
	}
	if lexical, err = liveLayoutLocalRenames(tokens, lexical, bindings); err != nil {
		return nil, err
	}
	for i := range tokens {
		tokens[i] = liveLayoutLexRename(tokens[i], lexical)
	}
	for _, canonical := range []string{"function(n,e,a,v,i,o){" + liveApplySource + "}", liveLayoutSave} {
		b, _ := liveLayoutLexemes(canonical)
		matches := []map[string]string{}
		for _, a := range tokens {
			if merged, ok := liveLayoutCorrespondence(a, b, bindings); ok {
				matches = append(matches, merged)
			}
		}
		if len(matches) == 0 {
			return nil, fmt.Errorf("layout lacks a complete apply/save anchor")
		}
		for from, to := range matches[0] {
			for _, match := range matches[1:] {
				if match[from] != to {
					return nil, fmt.Errorf("layout anchor has conflicting field correspondences")
				}
			}
			bindings[from] = to
		}
	}
	inverse := map[string]string{}
	for from, to := range bindings {
		inverse[to] = from
	}
	lexInverse := map[string]string{}
	for from, to := range lexical {
		lexInverse[to] = from
	}
	return &LiveVMLayout{bindings, inverse, lexical, lexInverse}, nil
}

func (l *LiveVMLayout) OriginalKey(canonical string) string {
	if l != nil {
		if key, ok := l.original[canonical]; ok {
			return key
		}
	}
	return canonical
}

func (l *LiveVMLayout) Fields() map[string]string {
	result := map[string]string{}
	if l != nil {
		for key, value := range l.canonical {
			result[key] = value
		}
	}
	return result
}

func liveLayoutRewrite(source string, mapping map[string]string, lexical ...map[string]string) (string, error) {
	var lex map[string]string
	if len(lexical) > 0 {
		lex = lexical[0]
	}
	target := func(token liveLayoutLexeme) (string, bool) {
		if token.property {
			to, ok := mapping[token.text]
			return to, ok
		}
		to, ok := lex[token.text]
		return to, ok
	}
	tokens, err := liveLayoutLexemes(source)
	if err != nil {
		return "", err
	}
	// All observed replacements are one ASCII identifier; retain every other
	// byte, including function whitespace/source text and literal key spelling.
	edits := []liveLayoutLexeme{}
	for _, token := range tokens {
		if to, ok := target(token); ok {
			token.text = to
			edits = append(edits, token)
		}
	}
	sort.Slice(edits, func(i, j int) bool { return edits[i].start > edits[j].start })
	for _, token := range edits {
		source = source[:token.start] + token.text + source[token.end:]
	}
	return source, nil
}

func (l *LiveVMLayout) Project(source string) (string, error) {
	if l == nil {
		return source, nil
	}
	return liveLayoutRewrite(source, l.canonical, l.lexCanonical)
}

func (l *LiveVMLayout) OriginalSource(canonical string) (string, error) {
	if l == nil {
		return canonical, nil
	}
	return liveLayoutRewrite(canonical, l.original, l.lexOriginal)
}

func (l *LiveVMLayout) record(fields map[string]LiveValue) LiveValue {
	actual := map[string]LiveValue{}
	for key, value := range fields {
		actual[l.OriginalKey(key)] = value
	}
	return liveRecord(actual)
}

// recordOne is record for a single field, with no map.
func (l *LiveVMLayout) recordOne(key string, value LiveValue) LiveValue {
	return LiveValue{Object: &liveControlRecord{one: l.OriginalKey(key), oneValue: value, hasOne: true}}
}

func (l *LiveVMLayout) field(value LiveValue, key string) (LiveValue, error) {
	return liveField(value, l.OriginalKey(key))
}
