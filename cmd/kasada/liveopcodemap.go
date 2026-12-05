package main

// The live instruction set, named.
//
// handlers.go carries a table of 87 opcode names for the p.js VM, matched
// positionally to the 87 handler bodies in source/handlers.json. The live
// ips.js builds are a different VM: their handler pool is encrypted, larger,
// and holds superinstructions rather than one-operation handlers.
// ExtractLiveScript says plainly that it "does not silently apply the old p.js
// opcode table to these superinstructions", and nothing since has named them.
// So the live VM has been executed for weeks without a readable instruction
// set, and every question about WHAT a given row collects has had to be
// answered by tracing rather than by reading.
//
// This mode names what can be named and reports the rest as what it is. It
// does not guess. A live handler earns a p.js name only when its decoded body
// is STRUCTURALLY IDENTICAL to a p.js body — same syntax tree shape after the
// obfuscated identifiers are canonicalised away. Everything else is reported
// with its source, its plan family and its operand reads, labelled
// unmatched, which is a finding and not a gap in the tool.
//
// Two match tiers are reported separately, because they carry different
// weight:
//
//	exact    identical after variable and property names are canonicalised.
//	         Numeric literals are preserved, so an environment slot index
//	         (`o[4]`) must agree. This is a real identification.
//	numeric  identical only once numeric literals are ALSO canonicalised.
//	         Weaker: the two bodies compute the same shape but may index
//	         different environment slots. Reported, never merged into exact.
import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

// liveOpcodeEntry is one slot of the live handler pool.
type liveOpcodeEntry struct {
	Instruction    *liveOpcodeInstruction    `json:"instruction,omitempty"`
	Plan           vm.LiveHandlerDescription `json:"source_plan"`
	Slot           int                       `json:"slot"`
	Family         string                    `json:"family"`
	Reads          int                       `json:"operand_reads"`
	Stores         bool                      `json:"stores_result"`
	Length         int                       `json:"source_length"`
	Match          string                    `json:"match"`
	Label          string                    `json:"structural_label"`
	Repeat         int                       `json:"repeat,omitempty"`
	Readers        string                    `json:"reader_signature,omitempty"`
	Derived        string                    `json:"derived_name,omitempty"`
	Sequence       []int                     `json:"pjs_sequence,omitempty"`
	SequenceOf     string                    `json:"pjs_sequence_names,omitempty"`
	PJSOpcode      int                       `json:"pjs_opcode"`
	PJSName        string                    `json:"pjs_name"`
	Candidates     []int                     `json:"pjs_candidates,omitempty"`
	CandidateNames []string                  `json:"pjs_candidate_names,omitempty"`
	Normalized     string                    `json:"normalized"`
	Source         string                    `json:"source"`
}

// liveOpcodeReserved are the identifiers that must survive canonicalisation:
// renaming them would make two different programs look alike.
var liveOpcodeReserved = map[string]bool{
	"var": true, "if": true, "else": true, "return": true, "function": true,
	"new": true, "typeof": true, "void": true, "in": true, "instanceof": true,
	"delete": true, "this": true, "null": true, "true": true, "false": true,
	"undefined": true, "NaN": true, "Infinity": true, "for": true, "while": true,
	"do": true, "break": true, "continue": true, "switch": true, "case": true,
	"default": true, "throw": true, "try": true, "catch": true, "finally": true,
	"Array": true, "Object": true, "String": true, "Number": true, "Boolean": true,
	"Math": true, "JSON": true, "Date": true, "RegExp": true, "Error": true,
	"TypeError": true, "Symbol": true, "Promise": true, "Proxy": true,
	"Reflect": true, "Function": true, "parseInt": true, "parseFloat": true,
	"isNaN": true, "arguments": true, "eval": true, "Set": true, "Map": true,
	"WeakMap": true, "WeakSet": true, "globalThis": true, "window": true,
}

// Quoted literals are indivisible tokens: words inside a string are data.
var liveOpcodeToken = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[A-Za-z_$][A-Za-z0-9_$]*|[0-9]+(?:\.[0-9]+)?|[^A-Za-z0-9_$\s]|\s+`)

// liveNormalizeHandler rewrites a handler body into a canonical form: every
// obfuscated identifier becomes xN in order of first appearance, every
// property name after a dot becomes pN in its own sequence, and whitespace is
// dropped. Two bodies that differ only in the obfuscator's name choices
// normalise to the same string.
//
// Properties get a separate sequence because a build renames its state fields
// (`n.R`, `n.o`) independently of its parameters, so sharing one counter would
// make the two sides disagree purely on interleaving.
func liveNormalizeHandler(source string, canonicalNumbers bool) string {
	// Split the handler signature from its body. p.js declares only the
	// parameters a handler actually uses, while the live builds always declare
	// all six, so the two sides must be compared by PARAMETER POSITION and on
	// the body alone. Numbering parameters and locals from one counter made
	// every shared handler look different purely because the live side had
	// three more parameters ahead of its first local.
	open, close := strings.Index(source, "("), strings.Index(source, ")")
	if open < 0 || close < open {
		return ""
	}
	parameters := map[string]string{}
	for position, name := range strings.Split(source[open+1:close], ",") {
		if name = strings.TrimSpace(name); name != "" {
			parameters[name] = fmt.Sprintf("a%d", position)
		}
	}
	body := source[close+1:]
	propertyKeys := liveOpcodePropertyKeys(source)
	tokens := liveOpcodeToken.FindAllStringIndex(body, -1)
	locals, properties, numbers := map[string]string{}, map[string]string{}, map[string]string{}
	var out strings.Builder
	afterDot := false
	for _, span := range tokens {
		token := body[span[0]:span[1]]
		switch {
		case strings.TrimSpace(token) == "":
			continue
		case token[0] >= '0' && token[0] <= '9':
			if canonicalNumbers {
				name, seen := numbers[token]
				if !seen {
					name = fmt.Sprintf("#%d", len(numbers))
					numbers[token] = name
				}
				out.WriteString(name)
			} else {
				out.WriteString(token)
			}
			afterDot = false
		case token[0] == '_' || token[0] == '$' ||
			(token[0] >= 'A' && token[0] <= 'Z') || (token[0] >= 'a' && token[0] <= 'z'):
			property := afterDot || propertyKeys[close+1+span[0]]
			if property && liveOpcodeFixedProperties[token] || !property && liveOpcodeReserved[token] {
				out.WriteString(token)
				afterDot = false
				break
			}
			if property {
				name, seen := properties[token]
				if !seen {
					name = fmt.Sprintf("p%d", len(properties))
					properties[token] = name
				}
				out.WriteString(name)
				afterDot = false
				break
			}
			// A parameter keeps its position. Anything else is a local, and a
			// local that SHADOWS a parameter (the live pool has handlers whose
			// loop variable reuses a parameter name) is still a local, so the
			// locals table is consulted first.
			if name, seen := locals[token]; seen {
				out.WriteString(name)
				afterDot = false
				break
			}
			if name, seen := parameters[token]; seen && !liveOpcodeShadowed(body, token) {
				out.WriteString(name)
				afterDot = false
				break
			}
			name := fmt.Sprintf("l%d", len(locals))
			locals[token] = name
			out.WriteString(name)
			afterDot = false
		default:
			out.WriteString(token)
			afterDot = token == "."
		}
	}
	return out.String()
}

// liveOpcodeShadowed reports whether the body declares its own binding for a
// name that is also a parameter. The live pool really does this — a handler
// declaring `for(var i=v(n),o=0;...)` shadows its own `i` and `o` parameters —
// and treating those as parameters would equate handlers that differ.
func liveOpcodeShadowed(body, name string) bool {
	return regexp.MustCompile(`(?:var\s|,)\s*` + regexp.QuoteMeta(name) + `\s*=`).MatchString(body)
}

// liveOperandReads counts the handler's reads of the instruction stream. Both
// VMs read operands by calling a reader on the machine, so `f(n)` for any
// single-letter reader is a read; this counts the calls rather than guessing
// an arity from the body's length.
var liveOperandReadPattern = regexp.MustCompile(`\b[A-Za-z_$][A-Za-z0-9_$]*\(n\)`)

func runLiveOpcodeMap(input, out, at string, delayedKey uint16) error {
	source, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	// An extraction dump is accepted directly. The handler pool is decrypted
	// under a TIME-BUCKETED key, so re-extracting a delivery captured on an
	// earlier day needs that day's exact timestamp or the checksum fails. The
	// dumps already carry the decoded pool, so mapping reads them rather than
	// making every past delivery depend on recovering its capture time.
	if extraction, ok, err := liveOpcodeExtractionDump(source); err != nil {
		return err
	} else if ok {
		return liveOpcodeReport(input, out, delayedKey, extraction)
	}
	when := time.Now()
	if at != "" {
		if when, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return err
		}
	}
	profile, err := vm.DetectLiveDecoderProfile(string(source))
	if err != nil {
		// A delivery the table cannot name is the normal case now, so fall
		// back to deriving the profile from the served bytes rather than
		// refusing to map it.
		candidates, derr := vm.DeriveLiveDecoderProfile(string(source))
		if derr != nil || len(candidates) == 0 {
			return fmt.Errorf("no profile for this delivery: detect %v, derive %v", err, derr)
		}
		profile = candidates[0]
	}
	extraction, err := vm.ExtractLiveProfileScript(string(source), when, delayedKey, profile)
	if err != nil {
		return err
	}
	layout, err := vm.DeriveLiveVMLayout(string(source), extraction.Handlers)
	if err != nil {
		return err
	}
	return liveOpcodeReportWithLayout(input, out, delayedKey, extraction.Handlers, layout)
}

// liveOpcodeExtractionDump reads an extraction.json written by an earlier live
// run. It returns ok=false for anything that is not one, so a plain ips.js
// delivery falls through to the decoder path.
func liveOpcodeExtractionDump(source []byte) ([]string, bool, error) {
	if !json.Valid(source) {
		return nil, false, nil
	}
	var dump struct {
		Handlers []string `json:"handlers"`
	}
	if err := json.Unmarshal(source, &dump); err != nil {
		return nil, false, nil
	}
	if len(dump.Handlers) == 0 {
		return nil, false, fmt.Errorf("JSON input carries no decoded handler pool")
	}
	return dump.Handlers, true, nil
}

func liveOpcodeReport(input, out string, delayedKey uint16, handlers []string) error {
	return liveOpcodeReportWithLayout(input, out, delayedKey, handlers, nil)
}

func liveOpcodeReportWithLayout(input, out string, delayedKey uint16, handlers []string, layout *vm.LiveVMLayout) error {
	pjs, err := os.ReadFile("source/handlers.json")
	if err != nil {
		return err
	}
	var pjsSources []string
	if err = json.Unmarshal(pjs, &pjsSources); err != nil {
		return err
	}
	names := vm.PJSOpcodeNames()
	if len(names) != len(pjsSources) {
		return fmt.Errorf("p.js table mismatch: %d names, %d bodies", len(names), len(pjsSources))
	}
	// Index the p.js bodies by both canonical forms. A shape shared by several
	// p.js opcodes is recorded as ambiguous rather than resolved arbitrarily.
	exact, numeric := map[string][]int{}, map[string][]int{}
	readers := map[string][]int{}
	for opcode, body := range pjsSources {
		exact[liveNormalizeHandler(body, false)] = append(exact[liveNormalizeHandler(body, false)], opcode)
		numeric[liveNormalizeHandler(body, true)] = append(numeric[liveNormalizeHandler(body, true)], opcode)
		readerForm := liveOpcodeCanonicalControl(liveOpcodeReaderForm(body))
		readers[readerForm] = append(readers[readerForm], opcode)
	}
	// Segment table for superinstruction decomposition, longest form first.
	segments := map[string][]int{}
	for opcode, body := range pjsSources {
		form := liveOpcodeCanonicalControl(liveOpcodePlaceholderForm(body))
		if form != "" {
			segments[form] = append(segments[form], opcode)
		}
	}
	order := make([]string, 0, len(segments))
	for form := range segments {
		order = append(order, form)
	}
	sort.Slice(order, func(i, j int) bool {
		if len(order[i]) != len(order[j]) {
			return len(order[i]) > len(order[j])
		}
		return order[i] < order[j]
	})
	templates := liveOpcodeTemplates(segments)
	entries := make([]liveOpcodeEntry, 0, len(handlers))
	families, matched := map[string]int{}, map[string]int{}
	used := map[int]bool{}
	for slot, body := range handlers {
		projected := body
		if layout != nil {
			projected, err = layout.Project(body)
			if err != nil {
				return fmt.Errorf("project handler slot %d: %w", slot, err)
			}
		}
		family := "unsupported"
		if plan, ok := compileLiveOpcodePlan(body, layout); ok {
			family = plan.Family()
		}
		families[family]++
		entry := liveOpcodeEntry{
			Slot: slot, Family: family, Length: len(body),
			Reads:      len(liveOperandReadPattern.FindAllString(projected, -1)),
			Stores:     strings.Contains(projected, "a(n,"),
			Match:      "none",
			Label:      liveOpcodeDerivedLabel(projected),
			PJSOpcode:  -1,
			Normalized: liveNormalizeHandler(projected, false),
			Source:     body,
		}
		if plan, ok := compileLiveOpcodePlan(body, layout); ok {
			entry.Plan = plan.Description()
			entry.Instruction = liveOpcodeInstructionMapping(body, projected, entry.Plan)
		}
		if hits := exact[entry.Normalized]; len(hits) == 1 {
			entry.Match, entry.PJSOpcode, entry.PJSName = "exact", hits[0], names[hits[0]]
			used[hits[0]] = true
		} else if len(hits) > 1 {
			entry.Match = "ambiguous-exact"
			entry.Candidates = append([]int(nil), hits...)
		} else if hits := numeric[liveNormalizeHandler(projected, true)]; len(hits) == 1 {
			entry.Match, entry.PJSOpcode, entry.PJSName = "numeric", hits[0], names[hits[0]]
			used[hits[0]] = true
		} else if len(hits) > 1 {
			entry.Match = "ambiguous-numeric"
			entry.Candidates = append([]int(nil), hits...)
		}
		// A reader VARIANT: same operation, different operand reader. Checked
		// before decomposition because "xor with both operands from e" is a
		// better answer than a tiling that happens to cover the same text.
		if entry.Match == "none" {
			if hits := readers[liveOpcodeCanonicalControl(liveOpcodeReaderForm(projected))]; len(hits) == 1 {
				entry.Match, entry.PJSOpcode, entry.PJSName = "reader-variant", hits[0], names[hits[0]]
				entry.Readers = liveOpcodeReaderSignature(projected)
				used[hits[0]] = true
			} else if len(hits) > 1 {
				entry.Match = "ambiguous-reader"
				entry.Candidates = append([]int(nil), hits...)
			}
		}
		for _, opcode := range entry.Candidates {
			entry.CandidateNames = append(entry.CandidateNames, names[opcode])
		}
		// The tiler picks one representative of a shared segment shape. It
		// cannot resolve a previously established ambiguity, so do not emit a
		// single candidate as a purported sequence for these entries.
		if entry.Match == "none" {
			form := liveOpcodePlaceholderForm(projected)
			// Specialize counted guards while original variable identities still
			// exist. Placeholder form merges the counter and scope locals into L.
			if expanded, count, ok := liveOpcodeExpandGuardedRepeat(projected); ok {
				expanded = liveOpcodeCanonicalControl(liveOpcodePlaceholderForm(expanded))
				if sequence := liveOpcodeDecompose(expanded, segments, order, templates); len(sequence) > 0 {
					entry.Repeat, entry.Sequence = count, sequence
					labels := make([]string, len(sequence))
					for i, opcode := range sequence {
						labels[i] = names[opcode]
					}
					entry.SequenceOf, entry.Match = strings.Join(labels, ";"), "unrolled-guarded"
					matched[entry.Match]++
					entries = append(entries, entry)
					continue
				}
			}
			// A counted loop is unrolled first, so the tiler sees the
			// operations the handler actually performs.
			if expanded, count, ok := liveOpcodeExpandRepeat(form); ok {
				expanded = liveOpcodeCanonicalControl(expanded)
				if sequence := liveOpcodeDecompose(expanded, segments, order, templates); len(sequence) > 0 {
					entry.Repeat = count
					entry.Sequence = sequence
					labels := make([]string, len(sequence))
					for i, opcode := range sequence {
						labels[i] = names[opcode]
					}
					entry.SequenceOf = strings.Join(labels, ";")
					entry.Match = "unrolled"
					matched[entry.Match]++
					entries = append(entries, entry)
					continue
				}
			}
			sequence := liveOpcodeDecompose(liveOpcodeCanonicalControl(form), segments, order, templates)
			abruptSplice := false
			if len(sequence) == 0 {
				if completed, ok := liveOpcodeCompleteAbruptSplice(projected); ok {
					sequence = liveOpcodeDecompose(liveOpcodeCanonicalControl(liveOpcodePlaceholderForm(completed)), segments, order, templates)
					abruptSplice = len(sequence) > 0
				}
			}
			if len(sequence) > 0 {
				entry.Sequence = sequence
				labels := make([]string, len(sequence))
				for i, opcode := range sequence {
					labels[i] = names[opcode]
				}
				entry.SequenceOf = strings.Join(labels, ";")
				if entry.Match == "none" {
					entry.Match = "decomposed"
					if abruptSplice {
						entry.Match = "decomposed-abrupt"
					}
				}
			}
		}
		if entry.Match == "none" {
			if derived := liveOpcodeDerivedOperation(projected); derived != "" {
				entry.Derived = derived
				entry.Readers = liveOpcodeReaderSignature(projected)
				entry.Match = "derived-operation"
			}
		}
		matched[entry.Match]++
		entries = append(entries, entry)
	}
	// A p.js operation used inside an identified superinstruction is used too.
	// Ambiguous covers remain separate and cannot establish an individual name.
	described, instructions := 0, 0
	for _, entry := range entries {
		if entry.Instruction != nil {
			instructions++
		}
		if len(entry.Plan.Operations) > 0 {
			described++
		}
		if !strings.HasPrefix(entry.Match, "ambiguous") {
			for _, opcode := range entry.Sequence {
				used[opcode] = true
			}
		}
	}
	unused := []string{}
	for opcode, name := range names {
		if !used[opcode] {
			unused = append(unused, fmt.Sprintf("%d:%s", opcode, name))
		}
	}
	sort.Strings(unused)
	report := map[string]any{
		"purpose": "Structural matches against p.js and separate source-bound executor-plan descriptions; " +
			"a plan description does not establish p.js equivalence or a runtime opcode identity.",
		"normalization_limitations": []string{
			"Matches compare alpha-renamed bindings and VM record fields, not arbitrary JavaScript observational equivalence.",
			"Renamed closure bindings can expose different inferred function names if descriptor installation fails; original-code validation retains those observations.",
			"Decomposition collapses local and record-field identities; whole-body tiling alone is not a semantic proof. Validate proposed sequences against the original handlers.",
		},
		"input": input,

		"handler_count":                           len(handlers),
		"pjs_opcode_count":                        len(names),
		"delayed_key":                             delayedKey,
		"match_counts":                            matched,
		"plan_families":                           families,
		"source_plan_descriptions":                described,
		"semantic_instructions_mapped":            instructions,
		"semantic_instructions_unmapped":          len(handlers) - instructions,
		"pjs_names_unmatched_by_any_live_handler": unused,
		"entries":                                 entries,
	}
	if layout != nil {
		report["vm_record_layout"] = layout.Fields()
	}
	if err = os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(out, "opcode-map.json")
	if err = os.WriteFile(path, append(encoded, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Printf("live opcode map: %d handlers, matches %v, families %v\n", len(handlers), matched, families)
	fmt.Printf("p.js names never matched (%d): %s\n", len(unused), strings.Join(unused, " "))
	fmt.Printf("written %s\n", path)
	return nil
}

func compileLiveOpcodePlan(source string, layout *vm.LiveVMLayout) (vm.LiveHandlerPlan, bool) {
	if layout != nil {
		return vm.CompileLiveHandlerWithLayout(source, layout)
	}
	return vm.CompileLiveHandler(source)
}

// liveOpcodeOperators are the JavaScript operators and operator-like keywords
// a handler body can carry, longest first so that `===` is not read as `==`
// followed by `=`, and `>>>` not as `>>`.
var liveOpcodeOperators = []string{
	">>>=", "===", "!==", ">>>", "**=", "<<=", ">>=", "&&=", "||=", "??=",
	"==", "!=", "<=", ">=", "&&", "||", "??", "**", "<<", ">>", "++", "--",
	"+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
	"+", "-", "*", "/", "%", "^", "|", "&", "~", "!", "<", ">",
}

// liveOpcodeOperatorWords are the keyword operators, matched as whole words.
var liveOpcodeOperatorWords = []string{"typeof", "instanceof", "in", "new", "delete", "void"}

var liveOpcodeWordPattern = regexp.MustCompile(`\b(?:typeof|instanceof|in|new|delete|void)\b`)

// liveOpcodeDerivedLabel summarises a handler body structurally. It is NOT a
// semantic name and does not claim to be one: it reports the operators the
// body applies, in source order, plus whether it loops and whether it writes a
// result back. For the 140 superinstructions that match no p.js opcode this is
// the honest alternative to inventing a name — two handlers with the same
// label do the same KIND of work, and the body stays in the report for anyone
// who needs the detail.
func liveOpcodeDerivedLabel(body string) string {
	// Strip the parameter list so that parameter names and the literal
	// "function" keyword do not contribute operators.
	if open := strings.Index(body, "{"); open >= 0 {
		body = body[open:]
	}
	parts := []string{}
	for position := 0; position < len(body); {
		if word := liveOpcodeWordPattern.FindStringIndex(body[position:]); word != nil && word[0] == 0 {
			parts = append(parts, body[position:position+word[1]])
			position += word[1]
			continue
		}
		matched := false
		for _, operator := range liveOpcodeOperators {
			if strings.HasPrefix(body[position:], operator) {
				// `=` alone is assignment, not an operation worth labelling,
				// and is excluded by not appearing in the operator list; a
				// compound assignment above has already matched.
				parts = append(parts, operator)
				position += len(operator)
				matched = true
				break
			}
		}
		if !matched {
			position++
		}
	}
	label := "nop"
	if len(parts) > 0 {
		label = strings.Join(parts, " ")
	}
	if strings.Contains(body, "for(") || strings.Contains(body, "while(") {
		label = "loop " + label
	}
	return label
}

// Superinstruction decomposition.
//
// 97 live handlers match no single p.js opcode, and slot 124 shows why: its
// body is `a(n,e(n)[e(n)]),a(n,new Array(e(n)))` followed by a scope-chain
// walk and a call — prop_get, new_array, scope_chain_get, prop_set and call
// concatenated into one handler. The live VM fuses p.js operations into
// superinstructions, so the map is not 181 opaque handlers but 181 SEQUENCES
// over the named set.
//
// Decomposition tiles a live body with p.js bodies and is accepted only when
// the tiling is EXACT — every token of the live body consumed, nothing left
// over. A partial or approximate cover is reported as a failure rather than as
// a best guess, because a decomposition that does not account for the whole
// body is not evidence about what the handler does.
//
// Matching uses a deliberately coarser normal form than the identification
// pass: every local collapses to `L` and every property to `P`. Fusing renames
// and merges locals (`var r=e(n),l=v(n)` for what were two declarations), so a
// form that distinguishes locals cannot match across the fusion boundary. The
// cost is that two distinct locals look alike, which is why an exact tiling of
// the whole body is required — that is what rules the false covers out.
func liveOpcodePlaceholderForm(source string) string {
	open, close := strings.Index(source, "("), strings.Index(source, ")")
	if open < 0 || close < open {
		return ""
	}
	parameters := map[string]string{}
	for position, name := range strings.Split(source[open+1:close], ",") {
		if name = strings.TrimSpace(name); name != "" {
			parameters[name] = fmt.Sprintf("a%d", position)
		}
	}
	start, end := strings.Index(source[close+1:], "{"), strings.LastIndex(source, "}")
	if start < 0 {
		return ""
	}
	start += close + 2
	if end < start {
		return ""
	}
	body := source[start:end]
	propertyKeys := liveOpcodePropertyKeys(source)
	var out strings.Builder
	afterDot := false
	for _, span := range liveOpcodeToken.FindAllStringIndex(body, -1) {
		token := body[span[0]:span[1]]
		switch {
		case strings.TrimSpace(token) == "":
			continue
		case token[0] >= '0' && token[0] <= '9':
			out.WriteString(token)
			afterDot = false
		case token[0] == '_' || token[0] == '$' ||
			(token[0] >= 'A' && token[0] <= 'Z') || (token[0] >= 'a' && token[0] <= 'z'):
			property := afterDot || propertyKeys[start+span[0]]
			switch {
			case property && liveOpcodeFixedProperties[token], !property && liveOpcodeReserved[token]:
				out.WriteString(token)
			case property:
				out.WriteString("P")
			default:
				if name, ok := parameters[token]; ok && !liveOpcodeShadowed(body, token) {
					out.WriteString(name)
				} else {
					out.WriteString("L")
				}
			}
			afterDot = false
		default:
			out.WriteString(token)
			afterDot = token == "."
		}
	}
	return out.String()
}

// liveOpcodeDecompose tiles target with the supplied p.js segment forms,
// returning the opcode sequence of an exact cover, or nil when none exists.
// Segments are tried longest first so a fused pair is preferred over a short
// shape that happens to prefix it, and positions that fail are memoised
// because the same suffix is reached by many different prefixes.
func liveOpcodeDecompose(target string, segments map[string][]int, order []string,
	templates []liveOpcodeTemplate) []int {
	failed := map[int]bool{}
	var walk func(position int) ([]int, bool)
	walk = func(position int) ([]int, bool) {
		if position == len(target) {
			return nil, true
		}
		if failed[position] {
			return nil, false
		}
		// Fusion joins statements with `;` or `,`, and a `,`-joined
		// declaration drops the following `var`. Consume any such separator
		// before trying to match the next segment.
		for _, separator := range []string{";var ", ";", ","} {
			if strings.HasPrefix(target[position:], separator) {
				if rest, ok := walk(position + len(separator)); ok {
					return rest, true
				}
			}
		}
		for _, form := range order {
			if !strings.HasPrefix(target[position:], form) {
				continue
			}
			if rest, ok := walk(position + len(form)); ok {
				return append(append([]int{}, segments[form][0]), rest...), true
			}
			// A `,`-joined declaration appears without its `var`, so a
			// segment that begins one is also tried with the keyword removed.
		}
		for _, form := range order {
			trimmed := strings.TrimPrefix(form, "var")
			if trimmed == form || !strings.HasPrefix(target[position:], trimmed) {
				continue
			}
			if rest, ok := walk(position + len(trimmed)); ok {
				return append(append([]int{}, segments[form][0]), rest...), true
			}
		}
		// A spliced template can begin at ANY position, not only at the
		// start: a handler may run operations before the loop it splices
		// into. For each template whose head matches here, every later
		// occurrence of its tail is tried as the splice's end, and the
		// operations between them must themselves tile exactly.
		for _, template := range templates {
			if !strings.HasPrefix(target[position:], template.Head) {
				continue
			}
			start := position + len(template.Head)
			for offset := 0; ; {
				index := strings.Index(target[start+offset:], template.Tail)
				if index < 0 {
					break
				}
				end := start + offset + index
				middle := strings.TrimPrefix(strings.TrimPrefix(target[start:end], ","), ";")
				offset += index + 1
				if middle == "" {
					continue
				}
				inner := liveOpcodeDecompose(middle, segments, order, templates)
				if len(inner) == 0 {
					continue
				}
				rest, ok := walk(end + len(template.Tail))
				if !ok {
					continue
				}
				return append(append(append([]int{template.Opcode}, inner...), rest...), nil...), true
			}
		}
		failed[position] = true
		return nil, false
	}
	sequence, ok := walk(0)
	if !ok {
		return nil
	}
	return sequence
}

// Spliced templates.
//
// The largest unmatched cluster (18 handlers labelled `loop in`) is
// `scope_chain_get` with extra operations inserted INSIDE its `if` block,
// before the `return`:
//
//	scope_chain_get  for(…)if(i in o.v){a(n,o.v[i]);return}throw 'ball'
//	slot 18          for(…)if(i in o.v){a(n,o.v[i]),e(n)[e(n)]=e(n);return}throw 'ball'
//
// Sequential tiling cannot express that, because the inserted operations are
// nested inside a segment rather than concatenated after it. A template splits
// a p.js form at a statement boundary that is followed by a block exit, so the
// tiler can match the head, tile the spliced operations, and then match the
// tail. The exact-cover requirement is unchanged: head, splice and tail
// together must consume every token.
type liveOpcodeTemplate struct {
	Head, Tail string
	Opcode     int
}

// liveOpcodeSplitPoints are the block exits a splice can precede. Both are
// statement boundaries inside a nested block, so an operation list inserted
// before them is still inside that block.
var liveOpcodeSplitPoints = []string{";return}", ";break}", ";continue}"}

// liveOpcodeTemplates derives every spliceable template from the p.js forms.
func liveOpcodeTemplates(segments map[string][]int) []liveOpcodeTemplate {
	templates := []liveOpcodeTemplate{}
	for form, opcodes := range segments {
		for _, point := range liveOpcodeSplitPoints {
			index := strings.Index(form, point)
			if index <= 0 {
				continue
			}
			templates = append(templates, liveOpcodeTemplate{
				Head: form[:index], Tail: form[index:], Opcode: opcodes[0],
			})
		}
	}
	sort.Slice(templates, func(i, j int) bool {
		if len(templates[i].Head) != len(templates[j].Head) {
			return len(templates[i].Head) > len(templates[j].Head)
		}
		return templates[i].Head < templates[j].Head
	})
	return templates
}

// Repeat-N loops and operand-reader variants.
//
// The 68 handlers that no single opcode and no flat tiling explained fall into
// two mechanisms, both visible by eye once the bodies are read:
//
//	slot 58   for(var a=0;a<3;a++)e(n)[e(n)]=e(n)
//	          -> prop_set, three times
//	slot 42   n:for(var i=0;i<2;i++){ <scope walk> continue n}
//	          -> a scope lookup, twice, with a labelled continue
//	slot 35   a(n,e(n)^e(n))
//	          -> p.js `xor` is a(n,e(n)^o(n)): the same OPERATION with a
//	             different operand READER
//
// So the live VM does not only fuse operations, it UNROLLS them, and it varies
// which reader supplies each operand. Both are reported rather than left as
// "unmatched", because "sort, three times" is an identification and "unknown"
// is not.

// liveOpcodeRepeat matches a counted loop at the start of a placeholder form,
// with or without a label, capturing the bound and the rest.
// It is NOT anchored: most of these handlers run operations BEFORE the loop
// (slot 9 is two prop_sets then a repeat-2), carry a label (slot 42 is
// `n:for(...)`), or hoist a read into the loop header (slot 104 is
// `for(var i=v(n),o=0;o<3;o++)`). The hoisted read is a real operation and is
// kept once, before the copies, rather than duplicated or dropped.
var liveOpcodeRepeat = regexp.MustCompile(
	`(?:L:)?for\(var(L=[^;]*?,)?L=0;L<(\d+);L\+\+\)`)

// liveOpcodeExpandRepeat rewrites a leading counted loop into its unrolled
// body, so the existing tiler can match it without knowing about loops. The
// body is taken as a balanced brace block, or as the single statement that
// follows when the loop has no braces.
//
// Returns the rewritten form and true when a loop was expanded.
func liveOpcodeExpandRepeat(target string) (string, int, bool) {
	match := liveOpcodeRepeat.FindStringSubmatchIndex(target)
	if match == nil {
		return "", 0, false
	}
	count, err := strconv.Atoi(target[match[4]:match[5]])
	if err != nil || count < 1 || count > 16 {
		return "", 0, false
	}
	prefix := target[:match[0]]
	hoist := ""
	if match[2] >= 0 {
		// `var<hoist>,L=0;...` — keep the hoisted read as one statement.
		hoist = "var" + strings.TrimSuffix(target[match[2]:match[3]], ",") + ";"
	}
	rest := target[match[1]:]
	body, tail := "", ""
	if strings.HasPrefix(rest, "{") {
		depth := 0
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					body, tail = rest[1:i], rest[i+1:]
					i = len(rest)
				}
			}
		}
		if body == "" {
			return "", 0, false
		}
	} else {
		// An unbraced loop body is one statement: up to the first `;` at depth
		// zero, or the whole remainder.
		depth, cut := 0, len(rest)
		for i := 0; i < len(rest); i++ {
			switch rest[i] {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			case ';':
				if depth == 0 {
					cut = i
					i = len(rest)
				}
			}
		}
		body, tail = rest[:cut], rest[cut:]
	}
	// A labelled `continue L` belongs to the loop, not to the body's own
	// operations, so it is dropped from each copy.
	body = strings.ReplaceAll(body, ";continueL", "")
	body = strings.ReplaceAll(body, ",continueL", "")
	copies := make([]string, count)
	for i := range copies {
		copies[i] = body
	}
	joined := strings.Join(copies, ";")
	if prefix != "" && !strings.HasSuffix(prefix, ";") && !strings.HasSuffix(prefix, "{") {
		prefix += ";"
	}
	if tail != "" && !strings.HasPrefix(tail, ";") && !strings.HasPrefix(tail, ",") &&
		!strings.HasPrefix(tail, "}") {
		tail = ";" + tail
	}
	return prefix + hoist + joined + tail, count, true
}

// liveOpcodeReaderForm collapses every operand READER call to a single token,
// so two handlers that differ only in which reader supplies an operand
// normalise alike. `a1(a0)` is the plain reader parameter and `L(a0)` is a
// reader taken out of the environment array; both become `R`.
var liveOpcodeReaderCall = regexp.MustCompile(`(?:a1|L)\(a0\)`)

func liveOpcodeReaderForm(source string) string {
	return liveOpcodeReaderCall.ReplaceAllString(liveOpcodePlaceholderForm(source), "R")
}

// liveOpcodeReaderSignature lists the readers a handler uses, in source order,
// as they appear in the ORIGINAL body: `e` for the reader parameter and the
// environment slot (`o[5]`) for an environment reader. It is what distinguishes
// a reader variant from the opcode it otherwise matches.
var liveOpcodeReaderUse = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)\(n\)`)
var liveOpcodeEnvBinding = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$]*)=o\[(\d+)\]`)

func liveOpcodeReaderSignature(source string) string {
	env := map[string]string{}
	for _, m := range liveOpcodeEnvBinding.FindAllStringSubmatch(source, -1) {
		env[m[1]] = "o[" + m[2] + "]"
	}
	parts := []string{}
	for _, m := range liveOpcodeReaderUse.FindAllStringSubmatch(source, -1) {
		if slot, ok := env[m[1]]; ok {
			parts = append(parts, slot)
			continue
		}
		parts = append(parts, m[1])
	}
	return strings.Join(parts, ",")
}

// Control-flow idiom canonicalisation.
//
// 28 of the unmatched handlers contain a counted loop, and NONE of their
// bodies tiled, because an unrolled body cannot use the control flow the
// original handler used. p.js `scope_chain_get` leaves the walk with `return`:
//
//	for(var i=e(n),r=v(n);r;r=r.m)if(i in r.s){a(n,r.s[i]);return}throw 'ball'
//
// Inside an unrolled loop `return` would abandon the whole handler, not one
// iteration, so the live compiler rewrites the early exit two ways:
//
//	flag      for(var o=e(n),r=!1,l=v(n);l;l=l.O)if(o in l.v){a(n,l.v[o]),r=!0;break}if(!r)throw 'ball'
//	labelled  n:for(...)if(o in r.v){a(n,r.v[o]);continue n}throw 'ball'
//
// Both perform exactly the operation `scope_chain_get` performs. This folds
// the two idioms back to the `return` form so the tiler can see that, and it
// is a REWRITE OF THE IDIOM ONLY: it does not touch which values are read,
// which properties are walked, or what is stored.
func liveOpcodeCanonicalControl(form string) string {
	// Found flags can be set before the spliced operations, rather than just
	// before break. Keep those operations in place while removing flag-only
	// bookkeeping, and require both halves of the found-flag idiom.
	if strings.Contains(form, ",L=!1,") && strings.Contains(form, "if(!L)throw") {
		form = strings.ReplaceAll(form, ",L=!0,", ",")
		form = strings.ReplaceAll(form, ",L=!0;break}", ";return}")
		form = strings.ReplaceAll(form, ";break}if(!L)throw", ";return}throw")
	}
	// Labelled continue: leaving the iteration early, which in the un-unrolled
	// handler is a return.
	form = liveOpcodeLabelledContinue.ReplaceAllString(form, ";return}")
	// Found-flag: the declaration, the set, the break, and the guarded throw.
	form = strings.ReplaceAll(form, ",L=!1,", ",")
	form = strings.ReplaceAll(form, ",L=!0;break}", ";return}")
	form = strings.ReplaceAll(form, "if(!L)throw", "throw")
	form = strings.ReplaceAll(form, "}throw", "}throw")
	// A label on the loop itself carries no operation.
	form = liveOpcodeLoopLabel.ReplaceAllString(form, "for(")
	return form
}

var (
	liveOpcodeLabelledContinue = regexp.MustCompile(`;continue(?:L|a\d)\}`)
	liveOpcodeLoopLabel        = regexp.MustCompile(`(?:L|a\d):\s*;?\s*for\(`)
)

// Derived names for operations p.js does not have.
//
// Some live handlers are a single store of a single operation and simply have
// no p.js counterpart: `a(n,e(n)>>r(n))` is a shift-right and the p.js table
// has no `>>` at all. Reporting those as "unmatched" understates the map —
// the instruction is not unknown, it just is not in the older build. So a
// single-operation handler gets a DERIVED name from its operator plus its
// operand readers, which is an identification, while anything with more
// structure than that stays unmatched rather than being guessed at.
var liveOpcodeOperatorNames = map[string]string{
	">>>": "ushr", "===": "strict_eq", "!==": "strict_ne", ">>": "shr",
	"<<": "shl", "==": "eq", "!=": "ne", "<=": "lte", ">=": "gte",
	"**": "exp", "+": "add", "-": "sub", "*": "mul", "/": "div", "%": "mod",
	"^": "xor", "|": "bitor", "&": "bitand", "<": "lt", ">": "gt",
	"~": "bitnot", "!": "lnot",
	"in": "in", "instanceof": "instanceof", "typeof": "typeof",
	"void": "void", "delete": "delete", "new": "construct",
}

// liveOpcodeSingleStore matches a handler whose whole body stores one
// expression: `a(n, <expr>)` with nothing else, after the environment readers
// have been bound.
var liveOpcodeSingleStore = regexp.MustCompile(
	`^(?:var\s*[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*o\[\d+\]\s*(?:,\s*[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*o\[\d+\]\s*)*;\s*)?a\(n,(.+)\)$`)

// liveOpcodeDerivedOperation names a single-operation handler, or returns "".
func liveOpcodeDerivedOperation(source string) string {
	open := strings.Index(source, "{")
	close := strings.LastIndex(source, "}")
	if open < 0 || close <= open {
		return ""
	}
	body := strings.TrimSpace(source[open+1 : close])
	match := liveOpcodeSingleStore.FindStringSubmatch(body)
	if match == nil {
		return ""
	}
	expression := match[1]
	// Exactly one operator, so the name is unambiguous. A body with two
	// operators is a fused expression and belongs to the tiler, not here.
	found, count := "", 0
	for _, token := range liveOpcodeOperators {
		if strings.Contains(expression, token) {
			// A longer operator containing this one has already matched, and
			// liveOpcodeOperators is ordered longest-first.
			if found != "" && strings.Contains(found, token) {
				continue
			}
			found = token
			count += strings.Count(expression, token)
		}
	}
	for _, word := range liveOpcodeOperatorWords {
		if regexp.MustCompile(`\b` + word + `\b`).MatchString(expression) {
			if found == "" {
				found = word
			}
			count++
		}
	}
	if found == "" || count != 1 {
		return ""
	}
	name, ok := liveOpcodeOperatorNames[found]
	if !ok {
		return ""
	}
	return name + "(" + liveOpcodeReaderSignature(source) + ")"
}
