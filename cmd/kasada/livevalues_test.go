package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func TestSharedMethodAliasesKeepTheirActualReceiver(t *testing.T) {
	// Establish the host behavior independently: unrelated arrays share slice,
	// and the receiver controls the returned elements.
	b, err := runGojaReference(`var keys=Object.keys({alpha:1,beta:2}),other=[7,9,11];console.log(JSON.stringify({shared:keys.slice===other.slice,keys:keys.slice(),other:other.slice()}));`)
	if err != nil {
		t.Fatal(err)
	}
	var original struct {
		Shared bool
		Keys   []string
		Other  []int
	}
	if err := json.Unmarshal(b, &original); err != nil {
		t.Fatal(err)
	}
	if !original.Shared || len(original.Keys) != 2 || len(original.Other) != 3 || original.Other[0] != 7 {
		t.Fatal("unexpected original shared-method behavior")
	}
	value := func(kind string, id int) *vm.LiveObservedValue { return &vm.LiveObservedValue{Type: kind, ID: id} }
	global, objectCtor, keysFn, sliceFn := value("object", 1), value("function", 10), value("function", 11), value("function", 30)
	keys, other, otherCopy, keysCopy := value("object", 20), value("object", 40), value("object", 50), value("object", 60)
	a := liveValueAudit{PropertyEvents: []map[string]any{
		{"sequence": 0, "pc": 0, "operation": "global", "result": global},
		{"sequence": 1, "pc": 1, "operation": "global-get", "key": "Object", "result": objectCtor},
		{"sequence": 2, "pc": 2, "operation": "get", "owner": objectCtor, "key": "keys", "result": keysFn},
		{"sequence": 4, "pc": 4, "operation": "get", "owner": keys, "key": "slice", "result": sliceFn},
		{"sequence": 6, "pc": 6, "operation": "get", "owner": other, "key": "slice", "result": sliceFn},
		{"sequence": 8, "pc": 50, "operation": "get", "owner": otherCopy, "key": "length", "result": &vm.LiveObservedValue{Type: "number", Value: json.RawMessage("3")}},
		{"sequence": 10, "pc": 60, "operation": "get", "owner": keysCopy, "key": "length", "result": &vm.LiveObservedValue{Type: "number", Value: json.RawMessage("2")}},
	}, Calls: []map[string]any{
		{"sequence": 3, "kind": "observed-native", "target": keysFn, "receiver": objectCtor, "result": keys},
		{"sequence": 7, "kind": "observed-native", "target": sliceFn, "receiver": other, "result": otherCopy},
		{"sequence": 9, "kind": "observed-native", "target": sliceFn, "receiver": keys, "result": keysCopy},
	}}
	out := t.TempDir()
	if err := a.provenance(filepath.Join(out, "absent-body.bin"), out); err != nil {
		t.Fatal(err)
	}
	b, err = os.ReadFile(filepath.Join(out, "field-provenance.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Sites []struct {
			PC   int
			Path string
		}
	}
	if err := json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, site := range report.Sites {
		if site.PC == 50 {
			t.Fatal("shared function identity falsely assigned the other array's origin")
		}
		if site.PC == 60 && site.Path == "window.Object.keys().slice().length" {
			found = true
		}
	}
	if !found {
		t.Fatal("lost the receiver-matched method result")
	}
}
