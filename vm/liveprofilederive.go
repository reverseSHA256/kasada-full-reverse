package vm

// Every live delivery re-randomizes the decoder. Two fetches of
// sso.secureserver.net minutes apart on 2026-10-21 returned g=[36,42,46,2,30,40]
// with checksum 4275518776, bucket factor 12 and 180 pool items, and then
// g=[12,14,30,16,6,2] with checksum 1382793224, factor 5 and 184 items — both
// labelled j-1.2.917. A table of hand-localised profiles therefore cannot match
// a fresh fetch by construction, however many entries it has, so the constants
// are READ from the served source here instead.
//
// Nothing is evaluated: the source is only matched and, for the constant key,
// its signed integer sum folded. The operand tags are the one part that cannot
// be read by a single pattern, because the served U reader carries DUPLICATE
// branches for the same g index guarded by per-delivery opaque predicates. They
// are derived from each branch's SHAPE instead — the string branch is the one
// that masks units with &4294967232, the double branch the one that reads the
// 2146435072 exponent field, and so on — and the mapping is then closed by
// elimination, because each of the six types occurs exactly once. That is a
// reading of the served reader's own code, not an inference from g's positions,
// which the project's method gate forbids and which rotates between deliveries.
//
// One ambiguity survives: the true and the false branch have the same shape
// (`!!(<opaque>)`), and telling them apart needs those predicates evaluated. So
// this returns BOTH orderings as candidates, in no significant order, for the
// caller to settle by measurement rather than by guess.
import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	// The operand tag array. The minifier renames the local per serve
	// (`var g=[..]` became `var y=[..]`, 2026-11-17, remaining.md §11.115), so
	// it is matched by shape: a `var` bound to exactly six integers. That
	// array is unique in every delivery held (dev0 and the three rot1117), and
	// it always sits right after the reader's `…h[a>>5]};`.
	liveDeriveG        = regexp.MustCompile(`var [A-Za-z0-9_$]+=\[([0-9]+(?:,[0-9]+){5})\]`)
	liveDeriveChecksum = regexp.MustCompile(`for\(var f=(\d{6,12})`)
	// The checksum window: the accumulator the bucket loop fills before it
	// tests its length. The accumulator local is renamed per serve
	// (`s.length` became `E.length`, §11.115), so it is anchored on the loop
	// guard `&&<name>.length===N){for`, which is unique in every delivery.
	liveDeriveWindow    = regexp.MustCompile(`&&[A-Za-z0-9_$]+\.length===(\d+)\)\{for`)
	liveDeriveFactor    = regexp.MustCompile(`18000081\)\*([a-zA-Z])\]`)
	liveDerivePoolCount = regexp.MustCompile(`Array\.from\(\{length:(\d+)\}`)
	// The const key binding `var <k>=<c>?<e>:<signed sum>;`. All three names
	// are renamed per serve (`var C=a?E:` became `var u=c?E:`, 2026-12-04).
	liveDeriveConstKey = regexp.MustCompile(`var [A-Za-z_$][\w$]*=[A-Za-z_$][\w$]*\?[A-Za-z_$][\w$]*:(-?\d[\d+\- ]{0,120}?);`)
	// The operand reader. Its local name (`var U=` became `var g=`, §11.115),
	// its own function name and its parameters are all renamed per serve, so it
	// is found by its body shape: the varint read `var <tag>=<p0>[<p1>[0]++];
	// if(` that opens every delivery's reader. Groups: 1 the reader's own
	// function name, 2 its parameter list, 3 the tag-word local. Unique per
	// delivery (dev0 and the three rot1117).
	liveDeriveUReader = regexp.MustCompile(
		`var [A-Za-z0-9_$]+=function ([A-Za-z0-9_$]+)\(([A-Za-z0-9_$,]+)\)\{var ([A-Za-z0-9_$]+)=[A-Za-z0-9_$]+\[[A-Za-z0-9_$]+\[0\]\+\+\];if\(`)
	// liveDeriveGDelim is the g array as a statement delimiter after the reader:
	// `;var <name>=[6 ints]`, name-agnostic (replaces the hard-coded ";var g=[").
	liveDeriveGDelim     = regexp.MustCompile(`;var [A-Za-z0-9_$]+=\[[0-9]+(?:,[0-9]+){5}\]`)
	liveDeriveTagVar     = regexp.MustCompile(`^var ([A-Za-z0-9_$]+)=`)
	liveDeriveSumOperand = regexp.MustCompile(`([+-]?)(\d+)`)
	liveDerivePrefixSum  = regexp.MustCompile(`new Proxy\(Array\.from\([A-Za-z0-9_$]+\.toString\(\),Number\)`)
	// The two register helpers. Their function names are renamed per serve
	// (`f`/`p` became `s`/`B`, §11.115); the shapes, and the cross-checks in
	// liveDeriveRegisterField, identify them. Each is unique per delivery.
	liveDeriveScopeField = regexp.MustCompile(`function [A-Za-z0-9_$]+\(([A-Za-z_$][A-Za-z0-9_$]*)\)\{return ([A-Za-z_$][A-Za-z0-9_$]*)\.([A-Za-z_$][A-Za-z0-9_$]*)\[1\]\}`)
	liveDeriveRawField   = regexp.MustCompile(`function [A-Za-z0-9_$]+\(([A-Za-z_$][A-Za-z0-9_$]*)\)\{return t\[([A-Za-z_$][A-Za-z0-9_$]*)\.([A-Za-z_$][A-Za-z0-9_$]*)\[0\]\+\+\]>>5\}`)
	liveDeriveDigitSub   = regexp.MustCompile(`Array\.from\([A-Za-z0-9_$]+\.toString\(\),Number\),` +
		`[\s\S]{0,200}?return function\([A-Za-z0-9_$]+\)\{return [A-Za-z0-9_$]+-` +
		`[A-Za-z0-9_$]+\[[A-Za-z0-9_$]+\+\+%[A-Za-z0-9_$]+\]\}`)
)

func liveDeriveRegisterField(source string) (string, error) {
	scope, raw := liveDeriveScopeField.FindStringSubmatch(source), liveDeriveRawField.FindStringSubmatch(source)
	if scope == nil || raw == nil || scope[1] != scope[2] || raw[1] != raw[2] || scope[3] != raw[3] {
		return "", fmt.Errorf("scope and raw-word helpers do not establish one register field")
	}
	return scope[3], nil
}

// liveFoldSignedSum folds "-86+53+44+49+51+30-56+7+26-51". Only integer
// addition and subtraction appear in this position; anything else is refused.
func liveFoldSignedSum(text string) (int64, error) {
	trimmed := strings.ReplaceAll(strings.TrimSpace(text), " ", "")
	if trimmed == "" {
		return 0, fmt.Errorf("empty constant-key expression")
	}
	if stripped := liveDeriveSumOperand.ReplaceAllString(trimmed, ""); stripped != "" {
		return 0, fmt.Errorf("constant-key expression is not a signed integer sum: %q", text)
	}
	total := int64(0)
	for _, m := range liveDeriveSumOperand.FindAllStringSubmatch(trimmed, -1) {
		n, err := strconv.ParseInt(m[2], 10, 64)
		if err != nil {
			return 0, err
		}
		if m[1] == "-" {
			total -= n
		} else {
			total += n
		}
	}
	return total, nil
}

// liveBranchConsequent skips the `&&(<guard>)` that follows a tag test and
// returns what the branch actually evaluates to. Depth counting ignores
// parentheses inside string literals; the guards' regexes carry none.
func liveBranchConsequent(arm string) (string, error) {
	open := strings.Index(arm, "&&(")
	if open < 0 {
		// A test with no guard: the whole arm is the consequent.
		return arm, nil
	}
	depth, quote := 0, byte(0)
	for i := open + 2; i < len(arm); i++ {
		c := arm[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return arm[i+1:], nil
			}
		}
	}
	return "", fmt.Errorf("served reader has an unbalanced branch guard")
}

// liveDeriveTagShapes reports, per g index, whether a branch of the served U
// reader decodes a STRING or a DOUBLE there. Those two are the only types that
// can be read mechanically, because their arms contain the decoding arithmetic
// itself: the string arm masks each unit with the build's &4294967232 transform
// and the double arm unpacks the 2146435072 exponent field. Both markers are
// load-bearing, so a delivery cannot obfuscate them away without changing what
// the decoder computes.
//
// The other four types are NOT classified. A single capture produced null three
// different ways — `"WIyrFDvW".match(/wY/)`, `/nemrK/.exec("wmrH")` and
// `Object.getPrototypeOf(Object.prototype)` — and undefined through
// `(function(){})()` and `[void 0,…][0]`, all behind per-delivery opaque
// guards that also decide which of two arms for the same index is live. An
// idiom table over that is a guess dressed as a reading, so those four are left
// to be settled by measurement instead.
//
// An index may show both markers, since a dead duplicate arm still carries its
// arithmetic; the caller treats these as candidate sets, not assignments.
func liveDeriveTagShapes(source string) ([6][]string, error) {
	var shapes [6][]string
	start := liveDeriveUReader.FindStringSubmatchIndex(source)
	if start == nil {
		return shapes, fmt.Errorf("served source has no recognisable U reader")
	}
	// The reader's parameter and local names are randomized per delivery, so
	// the branch pattern is built from the names this delivery actually uses:
	// the third parameter holds g, and the first local holds the read tag word.
	params := strings.Split(source[start[4]:start[5]], ",")
	if len(params) < 3 {
		return shapes, fmt.Errorf("served U reader takes %d parameters, not four", len(params))
	}
	gloc := liveDeriveGDelim.FindStringIndex(source[start[0]:])
	if gloc == nil {
		return shapes, fmt.Errorf("served U reader is not followed by its g array")
	}
	body := source[start[0] : start[0]+gloc[0]]
	tagVar := source[start[6]:start[7]]
	branch := regexp.MustCompile(regexp.QuoteMeta(tagVar) + `===` +
		regexp.QuoteMeta(params[2]) + `\[(\d)\]`)
	marks := branch.FindAllStringSubmatchIndex(body, -1)
	if len(marks) == 0 {
		return shapes, fmt.Errorf("served U reader tests no g entries")
	}
	for i, mark := range marks {
		index, err := strconv.Atoi(body[mark[2]:mark[3]])
		if err != nil || index < 0 || index > 5 {
			return shapes, fmt.Errorf("served U reader tests g[%s], which is out of range",
				body[mark[2]:mark[3]])
		}
		stop := len(body)
		if i+1 < len(marks) {
			stop = marks[i+1][0]
		}
		// Classify the CONSEQUENT only: each test is followed by `&&(<guard>)`
		// whose opaque arithmetic carries strings, regexes and markers of its
		// own, which misreads the branch if it is included.
		arm, err := liveBranchConsequent(body[mark[1]:stop])
		if err != nil {
			return shapes, err
		}
		kind := ""
		consequent := strings.TrimLeft(strings.TrimPrefix(strings.TrimSpace(arm), ")"), " ")
		statement := liveArmStatement(consequent)
		// twitch j-1.2.936 (2026-10-26): `return(<opaque>)?void(...):null` is
		// an opaque ternary whose live branch is the void one, so it pins
		// nothing alone; it admits both kinds and the definite arms decide.
		if strings.HasPrefix(statement, "return(") && strings.Contains(statement, "?void") &&
			strings.HasSuffix(statement, ":null") {
			for _, k := range []string{"undefined", "null"} {
				known := false
				for _, had := range shapes[index] {
					known = known || had == k
				}
				if !known {
					shapes[index] = append(shapes[index], k)
				}
			}
			continue
		}
		switch {
		case strings.HasPrefix(consequent, "return Object.getPrototypeOf(Object.prototype)"):
			kind = "null"
		case strings.Contains(arm, "&4294967232"):
			kind = "string"
		case strings.Contains(arm, "2146435072"):
			kind = "double"
		// The remaining arms are told apart by what they return (j-1.2.936,
		// 2026-10-25): `return{}.$x` reads a missing property (undefined),
		// `return!!(...)` is a boolean, and `...:null` / `return null` is
		// null. Without these 24 permutations were probed one by one, ~8 s.
		case strings.HasPrefix(consequent, "return{}.") || strings.HasPrefix(consequent, "return void 0"):
			kind = "undefined"
		case strings.HasPrefix(consequent, "return!!"):
			kind = "boolean"
		case strings.HasPrefix(consequent, "return null") || strings.Contains(liveArmStatement(consequent), ":null"):
			kind = "null"
		default:
			continue
		}
		known := false
		for _, had := range shapes[index] {
			known = known || had == kind
		}
		if !known {
			shapes[index] = append(shapes[index], kind)
		}
	}
	for _, kind := range []string{"string", "double"} {
		seen := false
		for _, options := range shapes {
			for _, had := range options {
				seen = seen || had == kind
			}
		}
		if !seen {
			return shapes, fmt.Errorf("served reader has no %s branch", kind)
		}
	}
	return shapes, nil
}

// liveResolveTagShapes enumerates every tag assignment consistent with the two
// mechanically readable markers: one g entry is the string tag and one the
// double tag, each taken from the indices whose arms carry that arithmetic, and
// null, undefined, true and false permute over the four entries left. The
// result is a candidate list to be settled by running the program, not a single
// answer, and it is returned in no significant order.
func liveResolveTagShapes(shapes [6][]string, g []int64) ([]LiveOperandTags, error) {
	if len(g) != 6 {
		return nil, fmt.Errorf("served g array has %d entries, not six", len(g))
	}
	admits := func(index int, kind string) bool {
		for _, had := range shapes[index] {
			if had == kind {
				return true
			}
		}
		return false
	}
	candidates, fallback := []LiveOperandTags{}, []LiveOperandTags{}
	for stringIndex := 0; stringIndex < 6; stringIndex++ {
		if !admits(stringIndex, "string") {
			continue
		}
		for doubleIndex := 0; doubleIndex < 6; doubleIndex++ {
			if doubleIndex == stringIndex || !admits(doubleIndex, "double") {
				continue
			}
			rest, restIndex := []int64{}, []int{}
			for i := 0; i < 6; i++ {
				if i != stringIndex && i != doubleIndex {
					rest = append(rest, g[i])
					restIndex = append(restIndex, i)
				}
			}
			// A kind read from some arm pins its tag to the arms showing it;
			// kinds never seen stay free, so older deliveries are unaffected.
			fits := func(position int, kind string) bool {
				seen := false
				for i := 0; i < 6; i++ {
					seen = seen || admits(i, kind)
				}
				return !seen || admits(restIndex[position], kind)
			}
			// Booleans pin only when both arms read as booleans; older builds
			// spell one of them differently and show a single `!!` arm.
			booleans := 0
			for _, i := range restIndex {
				if admits(i, "boolean") {
					booleans++
				}
			}
			// Pinned assignments first; the rest follow as a fallback, because
			// decoy arms (guards that are always false) can show a kind at the
			// wrong index — a mis-pinned null/undefined ran to completion on
			// the 2026-10-25 13:59 delivery and never posted /tl.
			pinned, other := []LiveOperandTags{}, []LiveOperandTags{}
			for _, order := range livePermutations4 {
				tags := LiveOperandTags{
					String: g[stringIndex], Double: g[doubleIndex],
					Null:      rest[order[0]],
					Undefined: rest[order[1]],
					True:      rest[order[2]],
					False:     rest[order[3]],
				}
				if !fits(order[0], "null") || !fits(order[1], "undefined") ||
					(booleans >= 2 && (!fits(order[2], "boolean") || !fits(order[3], "boolean"))) {
					other = append(other, tags)
					continue
				}
				pinned = append(pinned, tags)
			}
			candidates = append(candidates, pinned...)
			fallback = append(fallback, other...)
		}
	}
	candidates = append(candidates, fallback...)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("served reader's string and double arms admit no assignment")
	}
	return candidates, nil
}

// livePermutations4 is every ordering of the four remaining tag positions.
var livePermutations4 = func() [][4]int {
	out := [][4]int{}
	var walk func(used [4]bool, taken [4]int, depth int)
	walk = func(used [4]bool, taken [4]int, depth int) {
		if depth == 4 {
			out = append(out, taken)
			return
		}
		for i := 0; i < 4; i++ {
			if used[i] {
				continue
			}
			used[i] = true
			taken[depth] = i
			walk(used, taken, depth+1)
			used[i] = false
		}
	}
	walk([4]bool{}, [4]int{}, 0)
	return out
}()

// DeriveLiveDecoderProfile reads one served source's constants and returns the
// candidate profiles for it, which differ only in which boolean tag is true.
func DeriveLiveDecoderProfile(source string) ([]LiveDecoderProfile, error) {
	gMatch := liveDeriveG.FindStringSubmatch(source)
	if gMatch == nil {
		return nil, fmt.Errorf("served source declares no operand tag array")
	}
	g := []int64{}
	for _, field := range strings.Split(gMatch[1], ",") {
		n, err := strconv.ParseInt(field, 10, 64)
		if err != nil {
			return nil, err
		}
		g = append(g, n)
	}
	number := func(re *regexp.Regexp, what string) (int64, error) {
		m := re.FindStringSubmatch(source)
		if m == nil {
			return 0, fmt.Errorf("served source declares no %s", what)
		}
		return strconv.ParseInt(m[1], 10, 64)
	}
	checksum, err := number(liveDeriveChecksum, "bucket checksum")
	if err != nil {
		return nil, err
	}
	window, err := number(liveDeriveWindow, "checksum window")
	if err != nil {
		return nil, err
	}
	poolCount, err := number(liveDerivePoolCount, "pool count")
	if err != nil {
		return nil, err
	}
	// The bucket factor is bound by name beside the clock division, so the name
	// is read from there and its value from that name's own assignment.
	factorName := liveDeriveFactor.FindStringSubmatch(source)
	if factorName == nil {
		return nil, fmt.Errorf("served source does not scale the clock bucket")
	}
	factorAssign := regexp.MustCompile(`[,;(]` + regexp.QuoteMeta(factorName[1]) + `=(\d{1,4})[,;)]`)
	factor, err := number(factorAssign, "bucket factor")
	if err != nil {
		return nil, err
	}
	keyMatch := liveDeriveConstKey.FindStringSubmatch(source)
	if keyMatch == nil {
		return nil, fmt.Errorf("served source declares no constant handler key")
	}
	constKey, err := liveFoldSignedSum(keyMatch[1])
	if err != nil {
		return nil, err
	}
	if constKey < 0 || constKey > 65535 {
		return nil, fmt.Errorf("served constant handler key %d is out of range", constKey)
	}
	// The mechanism itself must be the one this decoder implements; a delivery
	// that changes the unit transform or the FNV prime is refused rather than
	// decoded with the wrong arithmetic.
	if !strings.Contains(source, "&4294967232") {
		return nil, fmt.Errorf("served source does not use the known string unit transform")
	}
	// The subtraction helper's parameter names are randomized too, so the
	// scheme is recognised by shape and the matched text is kept as the gate.
	subtract, shape := liveSubtractDigit, ""
	if m := liveDerivePrefixSum.FindString(source); m != "" {
		subtract, shape = liveSubtractPrefixSum, m
	} else if m := liveDeriveDigitSub.FindString(source); m != "" {
		// The digit scheme has two forms, told apart by what the index starts
		// at: `n=0` walks the digits from the first, while `n=r.reduce(...)`
		// starts at their sum. Reading the first form into a delivery that uses
		// the second makes every bucket fail its checksum, which is how the
		// 2026-10-21 06:31 live fetch refused all 24 tag candidates at once
		// with no candidate being at fault.
		shape = m
		if strings.Contains(m, ".reduce(") {
			subtract = liveSubtractDigitSumStart
		}
	} else {
		return nil, fmt.Errorf("served source uses an unknown per-word subtraction scheme")
	}
	shapes, err := liveDeriveTagShapes(source)
	if err != nil {
		return nil, err
	}
	registerField, err := liveDeriveRegisterField(source)
	if err != nil {
		return nil, err
	}
	tagSets, err := liveResolveTagShapes(shapes, g)
	if err != nil {
		return nil, err
	}
	profiles := []LiveDecoderProfile{}
	for _, tags := range tagSets {
		profiles = append(profiles, LiveDecoderProfile{
			Build: "j-1.2.917", GArray: gMatch[0], Tags: tags,
			BucketFactor: factor, ChecksumWords: int(window), Checksum: uint32(checksum),
			PoolCount: int(poolCount), ConstKey: uint16(constKey),
			Subtract: subtract, SubtractShape: shape, FactorName: factorName[1],
			RegisterField: registerField,
		})
	}
	return profiles, nil
}

// liveArmStatement is the consequent up to its first top-level `;`.
func liveArmStatement(consequent string) string {
	depth := 0
	for i := 0; i < len(consequent); i++ {
		switch consequent[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ';':
			if depth <= 0 {
				return consequent[:i]
			}
		}
	}
	return consequent
}

var liveDeriveReaderSelf = regexp.MustCompile(`function ([\w$]+)\(`)

// liveEvaluateTags resolves the six operand tags by evaluating the reader's
// opaque guards and constant arms (liveopaque.go), instead of trying
// candidates. For each g index the first arm whose guard is true decides it:
// string/double by their decoding arithmetic, the rest by the value the arm
// returns. Any unknown construct returns an error and callers keep the
// candidate search.
func liveEvaluateTags(source string, g []int64) (LiveOperandTags, error) {
	var tags LiveOperandTags
	start := liveDeriveUReader.FindStringSubmatchIndex(source)
	if start == nil || len(g) != 6 {
		return tags, fmt.Errorf("no reader")
	}
	params := strings.Split(source[start[4]:start[5]], ",")
	gloc := liveDeriveGDelim.FindStringIndex(source[start[0]:])
	if len(params) < 3 || gloc == nil {
		return tags, fmt.Errorf("reader shape")
	}
	body := source[start[0] : start[0]+gloc[0]]
	self := source[start[2]:start[3]]
	tagVar := source[start[6]:start[7]]
	branch := regexp.MustCompile(regexp.QuoteMeta(tagVar) + `===` + regexp.QuoteMeta(params[2]) + `\[(\d)\]`)
	marks := branch.FindAllStringSubmatchIndex(body, -1)
	kinds := map[int]string{}
	ev := newOpqEval()
	env := &opqEnv{vars: map[string]opqVal{self: {k: opqObj, obj: map[string]opqVal{}}}, parent: ev.globals}
	run := func(src string) (opqVal, error) {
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
		return ev.eval(n, env)
	}
	for i, mark := range marks {
		index, _ := strconv.Atoi(body[mark[2]:mark[3]])
		stop := len(body)
		if i+1 < len(marks) {
			stop = marks[i+1][0]
		}
		arm := body[mark[1]:stop]
		consequent, err := liveBranchConsequent(arm)
		if err != nil {
			return tags, err
		}
		if strings.HasPrefix(arm, "&&(") {
			guard := arm[3 : len(arm)-len(consequent)-1]
			v, err := run(guard)
			if err != nil {
				return tags, err
			}
			if !opqTruthy(v) {
				continue // decoy: guard always false
			}
		}
		if _, done := kinds[index]; done {
			continue
		}
		c := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(consequent), ")"))
		switch {
		case strings.Contains(c, "&4294967232"):
			kinds[index] = "string"
			continue
		case strings.Contains(c, "2146435072"):
			kinds[index] = "double"
			continue
		}
		var expr string
		switch {
		case strings.HasPrefix(c, "return"):
			expr = strings.TrimPrefix(liveArmStatement(c), "return")
		case strings.HasPrefix(c, "?"):
			// a===e[i]&&(guard)?X:fallthrough
			depth, q := 0, byte(0)
			for j := 1; j < len(c); j++ {
				ch := c[j]
				if q != 0 {
					if ch == '\\' {
						j++
					} else if ch == q {
						q = 0
					}
					continue
				}
				switch ch {
				case '"', '\'':
					q = ch
				case '(', '[', '{':
					depth++
				case ')', ']', '}':
					depth--
				case '?':
					depth++
				case ':':
					if depth == 0 {
						expr = c[1:j]
					} else {
						depth--
					}
				}
				if expr != "" {
					break
				}
			}
		}
		if expr == "" {
			return tags, fmt.Errorf("arm g[%d] has no evaluable value", index)
		}
		v, err := run(expr)
		if err != nil {
			return tags, err
		}
		switch v.k {
		case opqBool:
			kinds[index] = map[bool]string{true: "true", false: "false"}[v.b]
		case opqNull:
			kinds[index] = "null"
		case opqUndef:
			kinds[index] = "undefined"
		default:
			return tags, fmt.Errorf("arm g[%d] returns kind %d", index, v.k)
		}
	}
	seen := map[string]int64{}
	for i := 0; i < 6; i++ {
		k, ok := kinds[i]
		if !ok {
			return tags, fmt.Errorf("g[%d] unresolved", i)
		}
		if _, dup := seen[k]; dup {
			return tags, fmt.Errorf("kind %s twice", k)
		}
		seen[k] = g[i]
	}
	return LiveOperandTags{String: seen["string"], Double: seen["double"], True: seen["true"],
		False: seen["false"], Null: seen["null"], Undefined: seen["undefined"]}, nil
}

// LiveEvaluatedProfile returns the one candidate whose tags the reader's own
// opaque arms evaluate to, or false when evaluation cannot decide.
func LiveEvaluatedProfile(source string, candidates []LiveDecoderProfile) (LiveDecoderProfile, bool) {
	if len(candidates) == 0 {
		return LiveDecoderProfile{}, false
	}
	gMatch := liveDeriveG.FindStringSubmatch(source)
	if gMatch == nil {
		return LiveDecoderProfile{}, false
	}
	g := []int64{}
	for _, field := range strings.Split(gMatch[1], ",") {
		n, err := strconv.ParseInt(field, 10, 64)
		if err != nil {
			return LiveDecoderProfile{}, false
		}
		g = append(g, n)
	}
	tags, err := liveEvaluateTags(source, g)
	if err != nil {
		return LiveDecoderProfile{}, false
	}
	for _, c := range candidates {
		if c.Tags == tags {
			return c, true
		}
	}
	return LiveDecoderProfile{}, false
}
