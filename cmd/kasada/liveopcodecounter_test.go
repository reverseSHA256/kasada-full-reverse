package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/dop251/goja"
	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestLiveOpcodeGuardedOriginalEffects(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	raw, err := os.ReadFile("evidence/2026-10-21/sso-live-vm/extraction.json")
	if os.IsNotExist(err) {
		t.Skip("captured live handler pool unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	var dump struct{ Handlers []string }
	if err = json.Unmarshal(raw, &dump); err != nil {
		t.Fatal(err)
	}
	pjsRaw, err := os.ReadFile("source/handlers.json")
	if err != nil {
		t.Fatal(err)
	}
	var pjs []string
	if err = json.Unmarshal(pjsRaw, &pjs); err != nil {
		t.Fatal(err)
	}
	slots := []int{68, 92, 100, 103, 106, 111, 117, 144, 146, 151}
	handlers := []string{}
	for _, slot := range slots {
		handlers = append(handlers, dump.Handlers[slot])
	}
	out := t.TempDir()
	if err = liveOpcodeReport("controlled-originals", out, 0, handlers); err != nil {
		t.Fatal(err)
	}
	reportRaw, err := os.ReadFile(filepath.Join(out, "opcode-map.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report struct{ Entries []liveOpcodeEntry }
	if err = json.Unmarshal(reportRaw, &report); err != nil {
		t.Fatal(err)
	}
	expected := []string{
		"scope_chain_get;prop_set;scope_chain_get;scope_chain_get",
		"scope_chain_get;prop_get;prop_get;scope_chain_get",
		"scope_chain_set;scope_chain_get;prop_get;scope_chain_set;scope_chain_get",
		"scope_chain_get;scope_chain_get;prop_get;scope_chain_get",
		"scope_chain_get;prop_set;scope_chain_get",
		"scope_chain_get;prop_get;scope_chain_get;scope_chain_get",
		"scope_chain_get;prop_set;scope_chain_get;prop_set",
		"scope_chain_get;scope_chain_get;prop_set;scope_chain_get",
		"scope_chain_get;prop_get;scope_chain_get",
		"scope_chain_get;scope_chain_get;prop_get;prop_get",
	}
	for i, entry := range report.Entries {
		t.Run("slot_"+strconv.Itoa(slots[i]), func(t *testing.T) {
			if entry.SequenceOf != expected[i] {
				expanded, _, _ := liveOpcodeExpandGuardedRepeat(handlers[i])
				t.Fatalf("slot %d: got %q, want %q; expanded %s", slots[i], entry.SequenceOf, expected[i], expanded)
			}
			mapped := []string{}
			for _, opcode := range entry.Sequence {
				mapped = append(mapped, pjs[opcode])
			}
			for _, missing := range []bool{false, true} {
				for _, parent := range []bool{false, true} {
					for fault := 0; fault <= 20; fault++ {
						original := liveOpcodeOriginalEffectTrace(t, []string{handlers[i]}, missing, parent, fault)
						sequence := liveOpcodeOriginalEffectTrace(t, mapped, missing, parent, fault)
						if original != sequence {
							t.Fatalf("slot %d missing=%t parent=%t fault=%d: original %s, mapped %s", slots[i], missing, parent, fault, original, sequence)
						}
					}
				}
			}
		})
	}
}

// Execute ORIGINAL live and p.js handler bodies under a research-only engine.
// The fixture records operand reads, scope access, stores, object operations and
// abrupt prefixes. This does not evaluate JS on the Go header-emission path.
func liveOpcodeOriginalEffectTrace(t *testing.T, bodies []string, missing, parent bool, fault int, missingReadKey ...int) string {
	t.Helper()
	source := liveOpcodeOriginalEffectScript(bodies, missing, parent, fault, missingReadKey...)
	engine := goja.New()
	result, err := engine.RunString(source)
	if err != nil {
		t.Fatal(err)
	}
	return result.String()
}

func liveOpcodeOriginalEffectScript(bodies []string, missing, parent bool, fault int, missingReadKey ...int) string {
	source := `(function(){var log=[],reads=0,missing=MISSING,parent=PARENT,fault=FAULT,missingKey=MISSINGKEY,ids=new WeakMap(),subjects=new Map();
 function wire(v){return ids.has(v)?ids.get(v):String(v)}
 function subject(id){if(subjects.has(id))return subjects.get(id);var p=new Proxy({},{get:function(t,k){if(k===Symbol.toPrimitive)return function(hint){log.push("key:"+id+":"+hint);return "key-"+id};log.push("get:"+id+":"+String(k));return subject(id+"."+String(k))},set:function(t,k,v){log.push("set:"+id+":"+String(k)+":"+wire(v));return true}});ids.set(p,id);subjects.set(id,p);return p}
 function slotObject(label,found){return new Proxy({},{has:function(t,k){log.push("has:"+label+":"+String(k));return found&&k!=="key-read-"+missingKey},get:function(t,k){log.push("scope-get:"+label+":"+String(k));return subject(label+":"+String(k))},set:function(t,k,v){log.push("scope-set:"+label+":"+String(k)+":"+wire(v));return true}})}
 var upper={s:slotObject("upper",!missing),v:null,m:null,O:null};upper.v=upper.s;
 var lower={s:slotObject("lower",!missing&&!parent),v:null,m:upper,O:upper};lower.v=lower.s;
 function e(n){log.push("read");if(++reads===fault)throw "read-fault";return subject("read-"+reads)}
 function a(n,v){log.push("store:"+wire(v))}
 function v(n){log.push("scope");return lower}
 try{HANDLERS}catch(e){log.push("throw:"+String(e))}return JSON.stringify(log)})()`
	invocations := []string{}
	for _, body := range bodies {
		invocations = append(invocations, "("+body+")({},e,a,v,[],[]);")
	}
	missingKey := -1
	if len(missingReadKey) > 0 {
		missingKey = missingReadKey[0]
	}
	return strings.NewReplacer("MISSINGKEY", strconv.Itoa(missingKey), "MISSING", strconv.FormatBool(missing), "PARENT", strconv.FormatBool(parent), "FAULT", strconv.Itoa(fault), "HANDLERS", strings.Join(invocations, "\n")).Replace(source)
}
func TestLiveOpcodeGuardedRejectsObservableCounter(t *testing.T) {
	for _, body := range []string{
		`function(n,e,a,v,i,o){for(var i=0;i<2;i++){i++;i===0&&a(n,e(n))}}`,
		`function(n,e,a,v,i,o){for(var i=0;i<2;i++){i===0&&a(n,e(n))}a(n,i)}`,
		`function(n,e,a,v,i,o){for(var i=0;i<2;i++){function f(){return i}i===0&&a(n,e(n))}}`,
		`function(n,e,a,v,i,o){for(var r=i,i=0;i<2;i++){i===0&&a(n,e(n))}}`,
		`function(n,e,a,v,i,o){for(var r=i===0&&e(n),i=0;i<2;i++){i===0&&a(n,e(n))}}`,
	} {
		if _, _, ok := liveOpcodeExpandGuardedRepeat(body); ok {
			t.Fatalf("unsafe loop accepted: %s", body)
		}
	}
}

func TestLiveOpcodeCachedScopeOriginalEffects(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	raw, err := os.ReadFile("evidence/2026-10-21/sso-live-vm/extraction.json")
	if os.IsNotExist(err) {
		t.Skip("captured live handler pool unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	var dump struct{ Handlers []string }
	if err := json.Unmarshal(raw, &dump); err != nil {
		t.Fatal(err)
	}
	for _, slot := range []int{1, 104, 134, 135, 152, 166} {
		source := dump.Handlers[slot]
		plan, ok := vm.CompileLiveHandler(source)
		if !ok {
			t.Fatalf("slot %d has no source-bound plan", slot)
		}
		// Build an independent readable expansion from the exposed plan. The
		// original source is the oracle; operand-read faults test every abrupt
		// prefix. Repeated ordinary declarations would call v(n) too often.
		expansion := "function(n,e,a,v,i,o){var cached,key,value;"
		for _, operation := range plan.Description().Operations {
			switch operation {
			case "capture_scope":
				expansion += "cached=v(n);"
			case "cached_scope_init":
				expansion += "key=e(n);value=e(n);cached.v[key]=value;"
			case "cached_scope_decl":
				expansion += "key=e(n);cached.v[key]=void 0;"
			default:
				t.Fatalf("unexpected operation %q for slot %d", operation, slot)
			}
		}
		expansion += "}"
		for _, missing := range []bool{false, true} {
			for _, parent := range []bool{false, true} {
				for fault := 0; fault <= 20; fault++ {
					original := liveOpcodeOriginalEffectTrace(t, []string{source}, missing, parent, fault)
					expanded := liveOpcodeOriginalEffectTrace(t, []string{expansion}, missing, parent, fault)
					if original != expanded {
						t.Fatalf("slot %d fault=%d: original %s, expansion %s", slot, fault, original, expanded)
					}
				}
			}
		}
	}
}
