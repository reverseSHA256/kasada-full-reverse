package vm

import (
	"fmt"
	"strings"
	"testing"
)

// Slot storage must keep ES own-key order through inserts past the index
// threshold, tombstoned deletes, compaction and re-adds.
func TestLiveObjectSlotsKeepOrder(t *testing.T) {
	o, err := NewLiveOrdinaryObject(LivePrimitive(Null()), LiveCoercion{})
	if err != nil {
		t.Fatal(err)
	}
	key := func(s string) LiveValue { return LivePrimitive(String(s)) }
	model := []string{}
	define := func(name string) {
		if ok, err := o.DefineOwnProperty(key(name), LiveProperty{Value: key("v" + name), Writable: true, Enumerable: true, Configurable: true}); err != nil || !ok {
			t.Fatalf("define %s: %v %v", name, ok, err)
		}
		for _, m := range model {
			if m == name {
				return
			}
		}
		model = append(model, name)
	}
	remove := func(name string) {
		if ok, err := o.Delete(key(name)); err != nil || !ok {
			t.Fatalf("delete %s: %v %v", name, ok, err)
		}
		for i, m := range model {
			if m == name {
				model = append(model[:i], model[i+1:]...)
				return
			}
		}
	}
	check := func(step string) {
		keys, err := o.OrdinaryOwnKeys()
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, k := range keys {
			got = append(got, k.Primitive.Str)
		}
		// Model order: names only (no array indices used), insertion order.
		if strings.Join(got, ",") != strings.Join(model, ",") {
			t.Fatalf("%s: keys %v, want %v", step, got, model)
		}
		for _, name := range model {
			p, ok, err := o.OwnProperty(key(name))
			if err != nil || !ok || p.Value.Primitive.Str != "v"+name {
				t.Fatalf("%s: lookup %s = %v %v %v", step, name, p, ok, err)
			}
		}
		if _, ok, _ := o.OwnProperty(key("")); ok && !strings.Contains(","+strings.Join(model, ",")+",", ",,") {
			t.Fatalf("%s: tombstone visible as empty key", step)
		}
	}
	for i := 0; i < 5; i++ {
		define(fmt.Sprintf("k%d", i))
	}
	remove("k2")
	check("small")
	for i := 5; i < 40; i++ {
		define(fmt.Sprintf("k%d", i))
	}
	check("indexed")
	for i := 0; i < 40; i += 3 {
		if i != 2 {
			remove(fmt.Sprintf("k%d", i))
		}
	}
	check("tombstones")
	define("k3")
	define("k0")
	for i := 1; i < 30; i++ {
		if i%3 != 0 && i != 2 {
			remove(fmt.Sprintf("k%d", i))
		}
	}
	check("compacted")
	define("k1")
	define("")
	check("readd")
}

func TestLiveObjectAccessorSlotRoundTrip(t *testing.T) {
	r := newLiveObjectSlotRealm(t)
	getter, err := NewLiveFunction(r.Functions, LiveFunctionOptions{Name: "g"}, func(LiveValue, []LiveValue) (LiveValue, error) {
		return LivePrimitive(Number(1)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	o, _ := NewLiveOrdinaryObject(LivePrimitive(Null()), LiveCoercion{})
	want := LiveProperty{Accessor: true, Getter: LiveValue{Object: getter}, Enumerable: true}
	if ok, err := o.DefineOwnProperty(LivePrimitive(String("a")), want); err != nil || !ok {
		t.Fatal(ok, err)
	}
	got, ok, _ := o.OwnProperty(LivePrimitive(String("a")))
	if !ok || !got.Accessor || got.Getter.Object != want.Getter.Object || got.Setter.Object != nil || got.Writable || !got.Enumerable || got.Configurable {
		t.Fatalf("accessor round trip %+v", got)
	}
}

func newLiveObjectSlotRealm(t *testing.T) *LiveCoreRealm {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	return r
}
