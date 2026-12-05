package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

type liveLayoutToken struct {
	text     string
	property bool
	start    int
	end      int
}

func liveLayoutTokens(source string) []liveLayoutToken {
	keys := liveOpcodePropertyKeys(source)
	result := []liveLayoutToken{}
	afterDot := false
	for _, span := range liveOpcodeToken.FindAllStringIndex(source, -1) {
		word := source[span[0]:span[1]]
		if strings.TrimSpace(word) == "" {
			continue
		}
		property := afterDot || keys[span[0]]
		result = append(result, liveLayoutToken{word, property, span[0], span[1]})
		afterDot = word == "."
	}
	return result
}

// This is a research proposal, not a compiler fallback. Bindings, literals,
// public properties and every other token must remain byte-identical. Only
// property identifiers in AST-established positions may differ, bijectively.
func liveLayoutUnify(source, reference string, established map[string]string) (map[string]string, bool) {
	return liveLayoutUnifyTokens(liveLayoutTokens(source), liveLayoutTokens(reference), established)
}

func liveLayoutUnifyTokens(a, b []liveLayoutToken, established map[string]string) (map[string]string, bool) {
	if len(a) != len(b) {
		return nil, false
	}
	bindings, inverse := map[string]string{}, map[string]string{}
	for from, to := range established {
		bindings[from], inverse[to] = to, from
	}
	for i, left := range a {
		right := b[i]
		if left.property != right.property {
			return nil, false
		}
		if !left.property || liveOpcodeFixedProperties[left.text] || liveOpcodeFixedProperties[right.text] ||
			len(left.text) != 1 || len(right.text) != 1 {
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

func TestLiveLayoutUnificationPreservesCodeAndFieldIdentity(t *testing.T) {
	source := `function(n){n.r[1]={M:[],c:n.u}}`
	reference := `function(n){n.R[1]={v:[],O:n._}}`
	bindings, ok := liveLayoutUnify(source, reference, map[string]string{"r": "R"})
	if !ok || liveLayoutProject(source, bindings) != reference {
		t.Fatal("consistent record-field correspondence not preserved")
	}
	for _, pair := range [][2]string{
		{`function(n){n.r[1]=n.e}`, `function(other){other.R[1]=other.U}`},
		{`function(n){n.r[1]=n.e}`, `function(n){n.R[2]=n.U}`},
		{`function(n){n.r[1]=n.e}`, `function(n){n.R[1]=n.R}`},
		{`function(n){n.r.apply(n)}`, `function(n){n.R.call(n)}`},
		{`function(n){n.r.splice(n)}`, `function(n){n.R.concat(n)}`},
		{`function(n){n.r["a"]=1}`, `function(n){n.R["b"]=1}`},
	} {
		if _, ok := liveLayoutUnify(pair[0], pair[1], nil); ok {
			t.Fatalf("non-layout change accepted: %v", pair)
		}
	}
	if _, ok := liveLayoutUnify(`function(n){n.e=1}`, `function(n){n.T=1}`, map[string]string{"e": "U"}); ok {
		t.Fatal("conflicting established correspondence accepted")
	}
	if got := liveLayoutProject(`function(r){r.r["r"]={r:r}}`, map[string]string{"r": "R"}); got != `function(r){r.R["r"]={R:r}}` {
		t.Fatalf("projection modified a lexical binding or literal: %s", got)
	}
}

func liveLayoutProject(source string, bindings map[string]string) string {
	edits := []liveOpcodeSourceEdit{}
	for _, token := range liveLayoutTokens(source) {
		if replacement, ok := bindings[token.text]; ok && token.property {
			edits = append(edits, liveOpcodeSourceEdit{token.start, token.end, replacement})
		}
	}
	return liveOpcodeApplySourceEdits(source, edits)
}

func TestLiveCurrentHandlerLayoutProposal(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	current, err := os.ReadFile("evidence/2026-10-22/fp-current/decoder/extraction.json")
	if os.IsNotExist(err) {
		t.Skip("fresh extraction unavailable; run original-decoder proof first")
	}
	if err != nil {
		t.Fatal(err)
	}
	var extraction struct{ Handlers []string }
	if err := json.Unmarshal(current, &extraction); err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("evidence/2026-10-22/fp-current/baseline/ips.js")
	if err != nil {
		t.Fatal(err)
	}
	referenceSource, err := os.ReadFile("evidence/2026-10-21/sso-live-vm/ips-inline.js")
	if err != nil {
		t.Fatal(err)
	}
	bindings := map[string]string{}
	anchors := []map[string]any{}
	for _, name := range []string{"h", "D", "j"} {
		original, err := liveControlHelper(string(source), name)
		if err != nil {
			t.Fatal(err)
		}
		reference, err := liveControlHelper(string(referenceSource), name)
		if err != nil {
			t.Fatal(err)
		}
		merged, ok := liveLayoutUnify(original, reference, bindings)
		if !ok {
			t.Fatalf("original helper %s has more than a property-layout change", name)
		}
		bindings = merged
		anchors = append(anchors, map[string]any{"helper": name, "source": original, "reference": reference,
			"source_sha256": digest([]byte(original)), "reference_sha256": digest([]byte(reference))})
	}
	known := []string{}
	for _, path := range []string{"evidence/2026-10-21/sso-live-vm/extraction.json", "evidence/2026-10-21/fresh-vm-live/extraction.json"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var pool struct{ Handlers []string }
		if err := json.Unmarshal(raw, &pool); err != nil {
			t.Fatal(err)
		}
		known = append(known, pool.Handlers...)
	}
	knownTokens := make([][]liveLayoutToken, len(known))
	for i, source := range known {
		knownTokens[i] = liveLayoutTokens(source)
	}
	currentTokens := make([][]liveLayoutToken, len(extraction.Handlers))
	for i, source := range extraction.Handlers {
		currentTokens[i] = liveLayoutTokens(source)
	}
	// Only a mapping shared by every admissible complete-source match may
	// extend the helper-established layout. Conflicting matches stay unresolved.
	for {
		before := len(bindings)
		for _, handler := range currentTokens {
			matches := []map[string]string{}
			for _, reference := range knownTokens {
				if merged, ok := liveLayoutUnifyTokens(handler, reference, bindings); ok {
					matches = append(matches, merged)
				}
			}
			if len(matches) == 0 {
				continue
			}
			for from, to := range matches[0] {
				agrees := true
				for _, match := range matches[1:] {
					agrees = agrees && match[from] == to
				}
				if agrees {
					bindings[from] = to
				}
			}
		}
		if len(bindings) == before {
			break
		}
	}
	projected, unmatched := []string{}, []string{}
	for _, original := range extraction.Handlers {
		canonical := liveLayoutProject(original, bindings)
		projected = append(projected, canonical)
		if _, ok := vm.CompileLiveHandler(canonical); !ok {
			unmatched = append(unmatched, canonical)
		}
	}
	out := os.Getenv("LIVE_LAYOUT_EVIDENCE")
	if out != "" {
		if err := os.MkdirAll(out, 0700); err != nil {
			t.Fatal(err)
		}
		for filename, value := range map[string]any{
			"proposal.json": map[string]any{"source_sha256": digest(source), "reference_source_sha256": digest(referenceSource),
				"property_map": bindings, "helper_anchors": anchors, "handlers": len(projected), "unsupported_after_projection": len(unmatched),
				"scope": "Offline token/AST evidence only; projected text is not on the emission path and is not a runtime differential proof."},
			"projected-handlers.json": projected, "unmatched.json": unmatched,
		} {
			if err := writeJSON(filepath.Join(out, filename), value); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Logf("helper-bound layout has %d properties; %d/%d projected handlers have known plans", len(bindings), len(projected)-len(unmatched), len(projected))
}
