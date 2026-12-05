package vm

import (
	"encoding/json"
	"os"
	"testing"
)

// Object.prototype must carry V8's twelve own names in V8's order: the live
// program walks prototype chains and joins the names into /tl rows (decrypted
// real body rows 8 and 207, remaining.md §11.71). Seven were missing.
func TestLiveObjectPrototypeMatchesV8(t *testing.T) {
	b, err := os.ReadFile("testdata/liveobjectproto-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Names       []string `json:"names"`
		Descriptors []struct {
			K      string `json:"k"`
			Len    *int   `json:"len"`
			Access bool   `json:"accessor"`
		} `json:"descriptors"`
	}
	if err = json.Unmarshal(b, &report); err != nil {
		t.Fatal(err)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := r.ObjectPrototype.OrdinaryOwnKeys()
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, k := range keys {
		if k.Symbol == nil {
			got = append(got, k.Primitive.Str)
		}
	}
	if mustJSON(got) != mustJSON(report.Names) {
		t.Fatalf("own names\n got %v\nwant %v", got, report.Names)
	}
	for _, d := range report.Descriptors {
		p, _, _ := r.ObjectPrototype.OwnProperty(LivePrimitive(String(d.K)))
		if p.Enumerable || p.Accessor != d.Access {
			t.Errorf("%s descriptor %+v", d.K, p)
		}
		if d.Len != nil && p.Value.Object != nil {
			l, _ := p.Value.Object.Get(LivePrimitive(String("length")))
			if l.Primitive.Num != float64(*d.Len) {
				t.Errorf("%s.length = %v, want %d", d.K, l.Primitive.Num, *d.Len)
			}
		}
	}
	// Behaviour.
	o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	_ = o.Set(LivePrimitive(String("a")), LivePrimitive(Number(1)))
	getter, _ := r.NativeFunction("get g", 0, false, func(LiveValue, []LiveValue) (LiveValue, error) { return LivePrimitive(Number(7)), nil })
	_, _ = o.DefineOwnProperty(LivePrimitive(String("g")), LiveProperty{Accessor: true, Getter: LiveValue{Object: getter}, Configurable: true})
	call := func(name string, this LiveValue, args ...LiveValue) LiveValue {
		f, _ := r.ObjectPrototype.Get(LivePrimitive(String(name)))
		v, err := f.Object.(LiveCallable).Call(this, args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return v
	}
	self := LiveValue{Object: o}
	if v := call("__lookupGetter__", self, LivePrimitive(String("g"))); v.Object != getter {
		t.Errorf("__lookupGetter__ g = %+v", v)
	}
	if v := call("__lookupGetter__", self, LivePrimitive(String("a"))); v.Object != nil || v.Primitive.Kind != KindUndefined {
		t.Errorf("__lookupGetter__ a = %+v", v)
	}
	if v := call("isPrototypeOf", LiveValue{Object: r.ObjectPrototype}, self); !v.Primitive.Bool {
		t.Errorf("isPrototypeOf false")
	}
	if v := call("propertyIsEnumerable", self, LivePrimitive(String("a"))); !v.Primitive.Bool {
		t.Errorf("propertyIsEnumerable a false")
	}
	if v := call("propertyIsEnumerable", self, LivePrimitive(String("g"))); v.Primitive.Bool {
		t.Errorf("propertyIsEnumerable g true")
	}
	if v := call("toLocaleString", self); v.Primitive.Str != "[object Object]" {
		t.Errorf("toLocaleString = %q", v.Primitive.Str)
	}
}
