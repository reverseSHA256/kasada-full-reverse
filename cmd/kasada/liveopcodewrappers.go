package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func liveOpcodePJSReading(opcode int) string {
	name := strings.TrimRight(vm.PJSOpcodeNames()[opcode], "0123456789")
	operators := map[string]string{"div": "/", "xor": "^", "ne": "!=", "in": "in", "bitor": "|", "lt": "<", "gt": ">", "sub": "-", "mul": "*", "strict_ne": "!==", "mod": "%", "add": "+", "strict_eq": "===", "bitand": "&", "gte": ">=", "ushr": ">>>", "shl": "<<", "lte": "<=", "eq": "=="}
	if operator, ok := operators[name]; ok {
		return "Read the two source-specified operand kinds from left to right; compute first " + operator + " second with JavaScript conversions; then store."
	}
	readings := map[string]string{
		"prop_get":           "Read base then key; get base[key]; store the value. Key coercion/getters can execute code.",
		"prop_set":           "Read base, key and value; assign base[key] = value. Preserve conversion/setter effects and thrown values.",
		"set_finally_addr":   "Read the handler address and assign the current scope's finally field; no result store.",
		"set_catch_addr":     "Read the handler address and assign the current scope's catch field; no result store.",
		"scope_store_callee": "Read a slot key, obtain the current scope, read its callee and assign that callee to the slot.",
		"scope_decl":         "Read a slot key, obtain the current scope and assign undefined while retaining slot presence.",
		"scope_init":         "Read slot key and initial value, then obtain the current scope and assign the slot.",
		"scope_chain_set":    "Read key and value, then obtain scope; walk parent scopes using key in slots, write the first match and return; throw ball if absent.",
		"scope_chain_get":    "Read key, then obtain scope; walk parent scopes using key in slots, read/store the first match and return; throw ball if absent.",
		"new_array":          "Capture the current Array constructor, read the length, construct and store. The constructor is mutable.",
		"new_obj":            "Create a fresh object literal and store it; no operand read.",
		"empty_array":        "Create a fresh array literal and store it; no operand read.",
		"restore_try_state":  "Read key and current scope, take and clear its saved slot; restore saved return/jump/count only when the current pending completion does not take precedence. Full source defines each guard.",
		"save_try_state":     "Read key and scope; save parked return/jump target/jump count into a record in that slot, then clear the three scope fields.",
		"end_finally":        "Read saved-slot key and scope, clear the saved slot, then follow original pending-exception, jump, parked-return and saved-throw precedence. The source includes the branch-specific unwind operations.",
		"typeof":             "Read one tagged value, apply JavaScript typeof and store.",
		"bitnot":             "Read one tagged value, perform JavaScript numeric conversion and bitwise NOT, then store.",
		"lnot":               "Read one tagged value, apply JavaScript truthiness and logical NOT, then store.",
		"to_number":          "Read one tagged value, apply unary plus with JavaScript conversion and store.",
		"load_promise":       "Store realm[1][0], preserving its object identity.",
		"load_regenerator":   "Store realm[1][1], preserving its object identity.",
		"window_get":         "Read a key; get realm[0][key] and store, including accessor effects.",
		"store_exception":    "Read key and current scope; save the pending exception record in the slot, then clear the pending exception.",
		"delete":             "Read base and key into locals; delete base[key] and store the Boolean result.",
		"construct":          "Read constructor; read/copy arguments using slice; unshift undefined; construct through Function.bind.apply in original lookup/call order, then store.",
		"move":               "Read a tagged value and store it. Store reads its destination after the value has been evaluated.",
		"call":               "Read receiver, target and argument list. Matching VM metadata switches frames with captured scope/registry; otherwise execute target.apply(receiver,args). The call writes result register 2 rather than an ordinary destination store.",
		"create_closure":     "Read entry, name and length; capture scope and helper references; create callable frame construction and dispatch; attempt length/name descriptors; attach closure metadata/dispatch registry and store. Retain the original descriptor-failure behavior.",
		"new_regexp":         "Capture the current RegExp constructor, read source and flags, construct and store; malformed flags/patterns can throw.",
		"return":             "Read a value and call the original return helper, which parks/jumps for finally or restores caller registers and result 2.",
		"return_undefined":   "Call the original return helper with undefined without reading an ordinary operand.",
		"instanceof":         "Read operands with their source-defined reader kinds, apply instanceof and store; custom Symbol.hasInstance/prototype behavior can run code.",
		"get_exception":      "Store the short-circuit expression pendingException && pendingException.value, retaining nullish/falsy behavior.",
		"halt":               "Return null from the handler; this is the interpreter's stop marker.",
		"jump":               "Capture the frame register target, read a target and assign PC in the original evaluation order.",
		"clear_exception":    "Assign undefined to the pending exception field without reading a bytecode operand.",
		"load_this":          "Get the current scope's this value and store it.",
		"cond_jump":          "Read condition, then one target operand; assign PC on a truthy condition, otherwise read/discard the target.",
		"throw":              "Read a value and call the original throw helper; walk caller frames until a catch is found or propagate the thrown value.",
	}
	// Several call/jump opcode names carry an arity or sense in their suffix,
	// which must not be erased as an arithmetic reader-variant suffix.
	switch opcode {
	case 6:
		return "Read callee, first argument and second argument; call callee(first,second) and store the return value."
	case 29:
		return "Read callee and three arguments; call callee(first,second,third) and store."
	case 66:
		return "Read callee and one argument; call callee(argument) and store."
	case 69:
		return "Read callee; call it without arguments and store."
	case 86:
		return "Read condition, then one target operand; discard the target on a truthy condition, otherwise assign PC."
	}
	return readings[name]
}

type liveOpcodeWrapperEntry struct {
	Slot      int    `json:"slot"`
	Source    string `json:"source"`
	Name      string `json:"semantic_name"`
	Reference int    `json:"pjs522_reference"`
	Reading   string `json:"reading"`
	SHA256    string `json:"source_sha256"`
	Basis     string `json:"basis"`
}

func liveOpcodeReadWrapperVariant(path string, reference []string) ([]liveOpcodeWrapperEntry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	handlers, err := liveOpcodeWrapperHandlers(string(raw))
	if err != nil {
		return nil, err
	}
	index := map[string][]int{}
	for slot, source := range reference {
		key := liveNormalizeHandler(source, false)
		index[key] = append(index[key], slot)
	}
	entries := []liveOpcodeWrapperEntry{}
	for slot, source := range handlers {
		hits := index[liveNormalizeHandler(source, false)]
		basis := "whole-handler structural identity with the original 522 p.js handler after declared alpha/record normalization"
		if len(hits) > 1 {
			// D and j bind the observed canonical catch/finally record fields.
			throwHelper, e1 := liveControlHelper(string(raw), "D")
			returnHelper, e2 := liveControlHelper(string(raw), "j")
			if e1 == nil && e2 == nil && throwHelper == `function D(e,n){while(true){var r=e.R[1];if(!r){throw n}if(r.S){e.U={$:n};e.R[0]=r.S;return}e.R=r.R}}` && returnHelper == `function j(e,n){var r=f(e);r.g={$:n};r.j=void 0;r.p=void 0;if(r.y){e.R[0]=r.y}else{e.R=r.R;e.R[2]=n}}` {
				switch source {
				case `function(n,e){var a=e(n);n.R[1].y=a}`:
					hits = []int{1}
				case `function(n,e){var a=e(n);n.R[1].S=a}`:
					hits = []int{4}
				}
				basis = "complete original D/j helpers bind catch/finally field roles; whole-handler structural association to 522 p.js"
			}
		}
		if len(hits) != 1 {
			return nil, fmt.Errorf("wrapper %s slot %d has %d structural candidates: %s", path, slot, len(hits), source)
		}
		op := hits[0]
		reading := liveOpcodePJSReading(op)
		if reading == "" {
			return nil, fmt.Errorf("missing p.js reading %d", op)
		}
		entries = append(entries, liveOpcodeWrapperEntry{slot, source, vm.PJSOpcodeNames()[op], op, reading, digest([]byte(source)), basis})
	}
	return entries, nil
}

func liveOpcodeAppendWrapperVariants(doc *strings.Builder, paths []string, reference []string, evidence string) error {
	for _, path := range paths {
		entries, err := liveOpcodeReadWrapperVariant(path, reference)
		if err != nil {
			return err
		}
		dir := filepath.Join(evidence, "wrapper-"+strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)))
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		if err := writeJSON(filepath.Join(dir, "opcode-map.json"), map[string]any{"kind": "p.js wrapper; independent slot numbering", "input": path, "handler_count": len(entries), "entries": entries}); err != nil {
			return err
		}
		fmt.Fprintf(doc, "\n## Additional p.js wrapper: %s\n\nSource: [%s](%s). **%d handlers**, with this wrapper's own numeric slots. Each reference below is a structural association to the 522 table, not an assertion that the runtime numeric IDs agree or that alpha-renaming preserves function-name reflection. Catch/finally roles are checked against this source's original complete return/throw helpers.\n\n| Wrapper slot | Semantic name | 522 reference | Reading |\n| ---: | --- | ---: | --- |\n", filepath.Base(path), path, path, len(entries))
		for _, entry := range entries {
			fmt.Fprintf(doc, "| %d | %s | %d | %s |\n", entry.Slot, entry.Name, entry.Reference, liveOpcodeMarkdownCell(entry.Reading))
		}
		for _, entry := range entries {
			fmt.Fprintf(doc, "\n### %s opcode %d — %s\n\n%s\n\nEvidence basis: %s. Original SHA-256: %s.\n\n~~~javascript\n%s\n~~~\n", filepath.Base(path), entry.Slot, entry.Name, entry.Reading, entry.Basis, entry.SHA256, entry.Source)
		}
	}
	return nil
}

func liveOpcodeAppendTagNotes(doc *strings.Builder) {
	doc.WriteString("\n## Complete operand tag and reader reference\n\nOpcode numbers, operand tags, register words and string-table character decoding are distinct layers. K=41 from the supplied hint is not a universal opcode cipher key. The table below is generated from the established Go profile functions, with the p.js wrapper rows taken from their original readers. The 904 wrapper's complete original U reader is checked in Node and goja for all six tag meanings plus integer/register fallback and consumed widths. Never transfer a row to a rotating delivery solely because its advertised version looks similar.\n\n| Source/profile | String | Double | True | False | Null | Undefined |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n| p.js j-1.2.522 | 30 | 4 | 20 | 16 | 40 | 26 |\n| p.js j-1.2.904 | 46 | 26 | 22 | 24 | 20 | 50 |\n")
	for _, row := range []struct {
		name string
		tags vm.LiveOperandTags
	}{{"ips.js j-1.2.522", vm.Live522OperandTags()}, {"ips.js j-1.2.904", vm.Live904OperandTags()}, {"ips.js j-1.2.917", vm.Live917OperandTags()}} {
		t := row.tags
		fmt.Fprintf(doc, "| %s | %d | %d | %d | %d | %d | %d |\n", row.name, t.String, t.Double, t.True, t.False, t.Null, t.Undefined)
	}
	doc.WriteString("\nA tagged reader first checks the low bit: an odd signed word encodes an integer via word >> 1. An unrecognized even tag falls back to a register word, using signed word >> 5. A forced-register reader bypasses tag dispatch and always uses word >> 5. String operands consume length then table offset; indexing is in UTF-16 code units. The live kernel preserves the original slice clamping/negative-index behavior; the static p.js decoder rejects invalid table slices. Double operands consume high and low words after the tag, with the source's binary64 reconstruction and observed NaN details. These differences are retained rather than silently assuming identical readers.\n\nThe ordinary destination store consumes its own register word after evaluating the result expression. Conditional branches consume the condition plus one selected target read, even though the source contains two mutually exclusive target expressions. Calls that switch VM frames can instead write result register 2 and consume no ordinary store destination. Counted loops and fused handlers can consume many more operands than a syntactic call count suggests.\n\nThe live dispatch environment holds return helper, throw helper, frame constructor, interpreter dispatch, closure metadata key and raw-register reader at positions 0 through 5. Realm records are separate: realm[0] global, realm[1] Promise/regenerator pair, realm[2] program, realm[3] handler/dispatch record in the established fixture. Record names rotate and must be bound from the original helper/handler anchors.\n\nSHA-256/HMAC, proof-of-work, fingerprint collectors, transport and TL encryption are programs assembled from these instructions, not additional numeric opcode tables. The bundled SHA/HMAC implementation does not imply calls to crypto.subtle. Source entry points: vm/crypto.go, work.go, livepow.go, livecipher.go, liveciphermodule.go, livedata.go and livekernel.go. Build/session-specific application constants and PCs must retain their own provenance.\n")
}
