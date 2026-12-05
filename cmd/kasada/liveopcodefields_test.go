package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLiveOpcodePropertyNamespaces(t *testing.T) {
	// Record keys can have the same spelling as an unrelated parameter.
	a := `function(n,e,a,v){var key=e(n),scope=v(n);scope.slots[key]={a:scope.first,o:scope.second,i:scope.third}}`
	b := `function(n,e,a,v){var key=e(n),scope=v(n);scope.slots[key]={x:scope.first,y:scope.second,z:scope.third}}`
	for _, normalize := range []func(string) string{
		func(s string) string { return liveNormalizeHandler(s, false) },
		liveOpcodePlaceholderForm,
	} {
		if normalize(a) != normalize(b) {
			t.Fatal("object keys confused with lexical parameter bindings")
		}
		for _, pair := range [][2]string{
			{`function(n,e,a){a(n,e(n).apply)}`, `function(n,e,a){a(n,e(n).call)}`},
			{`function(n,e,a){a(n,e(n).push)}`, `function(n,e,a){a(n,e(n).pop)}`},
			{`function(n,e,a){a(n,{get:e(n)})}`, `function(n,e,a){a(n,{set:e(n)})}`},
			{`function(n,e,a){a(n,{"a":e(n)})}`, `function(n,e,a){a(n,{"b":e(n)})}`},
			{`function(n,e,a){a(n,{[e]:e(n)})}`, `function(n,e,a){a(n,{e:e(n)})}`},
		} {
			if normalize(pair[0]) == normalize(pair[1]) {
				t.Fatalf("observable property distinction erased: %v", pair)
			}
		}
	}
	if liveNormalizeHandler(`function(n,e,a){a(n,{x:e(n),y:e(n)})}`, false) ==
		liveNormalizeHandler(`function(n,e,a){a(n,{x:e(n),x:e(n)})}`, false) {
		t.Fatal("exact normalization erased repeated-key identity")
	}
}

func TestLiveOpcodeAmbiguityRetainsAllCandidates(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	out := t.TempDir()
	handlers := []string{
		`function(n,e,a,v,i,o){var a=e(n);n.R[1].y=a}`,
		`function(n,e,a,v,i,o){var a=e(n);n.R[1].S=a}`,
		`function(n,e,a,v,i,o){var r=o[5];a(n,r(n)!=r(n))}`,
	}
	if err := liveOpcodeReport("ambiguity-regression", out, 0, handlers); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(out, "opcode-map.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report struct{ Entries []liveOpcodeEntry }
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	for i, entry := range report.Entries {
		want := []int{1, 4}
		if i == 2 {
			want = []int{7, 31}
		}
		if !strings.HasPrefix(entry.Match, "ambiguous-") || !reflect.DeepEqual(entry.Candidates, want) ||
			len(entry.CandidateNames) != len(want) || entry.PJSOpcode != -1 || len(entry.Sequence) != 0 {
			t.Fatalf("ambiguous entry silently selected an opcode: %+v", entry)
		}
	}
}
