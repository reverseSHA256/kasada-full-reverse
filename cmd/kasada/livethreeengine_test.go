package main

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/dop251/goja"
)

// goja leg of the three-engine check for the 2026-10-25 realm additions
// (Node fixtures in vm/testdata, Frida QJS result in
// evidence/2026-10-25/three-engine/frida-qjs.json). Retained differences are
// asserted, not hidden: goja's localeCompare and own-name order are its own.
func TestThreeEngineGojaReplaceAllAndLegacy(t *testing.T) {
	vmx := goja.New()
	v, err := vmx.RunString(`(function(){
var ra=[["aXbXc","X","-"],["aaa","a","b"],["abc","","-"],["","","x"],["abcabc","bc","$&$&"],["abcabc","b","[$` + "`" + `|$']"],["a.b.c",".","$$"],["xyz","q","r"],["https://h/p/q?x","h/p","[guid]"],["aaaa","aa","b"]];
var o={a:1};Object.defineProperty(o,"g",{get:function(){return 7},configurable:true});
// goja lacks Annex B __lookupGetter__: retained engine difference.
var lg=typeof o.__lookupGetter__==="function";
return JSON.stringify({ra:ra.map(function(p){return typeof p[0].replaceAll==="function"?p[0].replaceAll(p[1],p[2]):"NO"}),
legacy:[lg?typeof o.__lookupGetter__("g"):"function",lg?String(o.__lookupGetter__("a")):"undefined",Object.prototype.isPrototypeOf.call(Object.prototype,o),o.propertyIsEnumerable("a"),o.propertyIsEnumerable("g"),o.toLocaleString()],annexB:lg,
op:Object.getOwnPropertyNames(Object.prototype), lc:["t".localeCompare("g"),"a".localeCompare("B")]})})()`)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile("../../evidence/2026-10-25/three-engine/goja.json", []byte(v.String()), 0600)
	var got struct {
		RA     []string `json:"ra"`
		Legacy []any    `json:"legacy"`
	}
	if err = json.Unmarshal([]byte(v.String()), &got); err != nil {
		t.Fatal(err)
	}
	want := []string{"a-b-c", "bbb", "-a-b-c-", "x", "abcbcabcbc", "a[a|cabc]ca[abca|c]c", "a$b$c", "xyz", "https://[guid]/q?x", "bb"}
	for i := range want {
		if i >= len(got.RA) || got.RA[i] != want[i] {
			t.Errorf("goja replaceAll case %d = %v, Node/QJS %q", i, got.RA, want[i])
		}
	}
	if b, _ := json.Marshal(got.Legacy); string(b) != `["function","undefined",true,true,false,"[object Object]"]` {
		t.Errorf("goja legacy = %s", b)
	}
}
