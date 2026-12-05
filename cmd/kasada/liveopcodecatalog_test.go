package main

import (
	"strings"
	"testing"
)

func TestLiveOpcodeCatalogRefusesUnmappedSources(t *testing.T) {
	if _, _, err := liveOpcodeCatalogBind([]string{`function(n,e,a,v,i,o){a(n,42)}`}, ""); err == nil {
		t.Fatal("unsupported original was accepted as a mapped operation")
	}
	for _, source := range []string{
		`function(n,e,a,v,i,o){var r=o[5];a(n,r(n)!=r(n))}`,
		`function(n,e,a,v,i,o){a(n,e(n)+e(n)-e(n))}`,
	} {
		_, descriptions, err := liveOpcodeCatalogBind([]string{source}, "")
		if err != nil || len(descriptions) != 1 || descriptions[0].SHA256 != digest([]byte(source)) {
			t.Fatalf("lost original-source identity: %v %v", descriptions, err)
		}
	}
}

func TestLiveOpcodeCatalogKeepsStructuralUncertainty(t *testing.T) {
	entry := liveOpcodeEntry{PJSOpcode: -1, Match: "ambiguous-reader", Candidates: []int{7, 31}, CandidateNames: []string{"ne", "ne2"}}
	association := liveOpcodeAssociation(entry)
	if !strings.Contains(association, "no selection") || !strings.Contains(association, "[7 31]") {
		t.Fatal("ambiguous p.js association selected a representative")
	}
	cell := liveOpcodeMarkdownCell("primitive:|; a<b & c>d")
	if strings.ContainsAny(cell, "|<>") || !strings.Contains(cell, "&#124;") {
		t.Fatalf("table breaks on operator characters: %s", cell)
	}
}

func TestLiveOpcodeSemanticMappingKeepsOperandsLiteralsAndIdentity(t *testing.T) {
	for _, source := range []string{
		`function(n,e,a,v,i,o){var r=o[5];a(n,r(n)!=r(n))}`,
		`function(n,e,a,v,i,o){var v="keyinput",i=e(n);a(n,i[v])}`,
		`function(n,e,a,v,i,o){var v="cmd.exe /c",i=e(n);a(n,i[v])}`,
	} {
		_, descriptions, err := liveOpcodeCatalogBind([]string{source}, "")
		if err != nil {
			t.Fatal(err)
		}
		mapping := liveOpcodeInstructionMapping(source, source, descriptions[0])
		if mapping == nil || mapping.OriginalSHA256 != digest([]byte(source)) || mapping.Name == "" {
			t.Fatal("missing source-bound instruction")
		}
		if len(descriptions[0].Readers) > 0 && !strings.Contains(mapping.Name, "register,register") {
			t.Fatal("reader identities collapsed")
		}
		if len(descriptions[0].Readers) == 0 && len(mapping.StringLiterals) != 1 {
			t.Fatal("literal property key was lost")
		}
		if liveOpcodeInstructionMapping(source+" ", source, descriptions[0]) != nil {
			t.Fatal("changed original accepted without matching source identity")
		}
	}
}
