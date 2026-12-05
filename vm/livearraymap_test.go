package vm

import "testing"

// Checks against evidence/2026-10-17/arraymap/original/node.json
// (goja and Frida QJS identical).
func TestLiveArrayMapMatchesOriginal(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	key := func(s string) LiveValue { return LivePrimitive(String(s)) }
	n := func(x float64) LiveValue { return LivePrimitive(Number(x)) }
	mv, _ := r.ArrayPrototype.Get(key("map"))
	m, ok := mv.Object.(*LiveFunction)
	if !ok {
		t.Fatal("Array.prototype.map missing")
	}
	// meta: name "map", length 1, writable, non-enumerable, configurable
	name, _ := m.Get(key("name"))
	length, _ := m.Get(key("length"))
	d, _, _ := r.ArrayPrototype.OwnProperty(key("map"))
	if name.Primitive.Str != "map" || length.Primitive.Num != 1 || !d.Writable || d.Enumerable || !d.Configurable {
		t.Fatal("meta differs")
	}
	// basic: [1,2,3].map(v*2) -> [2,4,6], callback sees (v, i, a)
	src, _ := r.newArray([]LiveValue{n(1), n(2), n(3)})
	seen := []float64{}
	double, _ := r.NativeFunction("", 1, false, func(_ LiveValue, a []LiveValue) (LiveValue, error) {
		seen = append(seen, a[1].Primitive.Num)
		return n(a[0].Primitive.Num * 2), nil
	})
	out, err := m.Call(src, []LiveValue{{Object: double}})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []float64{2, 4, 6} {
		v, _ := out.Object.Get(key(itoa(i)))
		if v.Primitive.Num != want {
			t.Fatalf("basic[%d]=%v", i, v.Primitive.Num)
		}
	}
	if len(seen) != 3 || seen[2] != 2 {
		t.Fatalf("indices %v", seen)
	}
	// holes: [1,,3] -> length 3, index 1 absent, callback skipped at 1
	holey, _ := r.newArray(nil)
	h := holey.Object.(*LiveArray)
	_ = h.Set(key("0"), n(1))
	_ = h.Set(key("2"), n(3))
	_ = h.Set(key("length"), n(3))
	visits := []float64{}
	id, _ := r.NativeFunction("", 1, false, func(_ LiveValue, a []LiveValue) (LiveValue, error) {
		visits = append(visits, a[1].Primitive.Num)
		return a[0], nil
	})
	res, err := m.Call(holey, []LiveValue{{Object: id}})
	if err != nil {
		t.Fatal(err)
	}
	l, _ := res.Object.Get(key("length"))
	has1, _ := res.Object.Has(key("1"))
	if l.Primitive.Num != 3 || has1 || len(visits) != 2 {
		t.Fatalf("holes: len %v has1 %v visits %v", l.Primitive.Num, has1, visits)
	}
	// non-callable callback and null receiver throw TypeError
	thrown := func(err error) string {
		var th *LiveThrown
		if !asLiveThrown(err, &th) {
			t.Fatalf("want JS throw, got %v", err)
		}
		nm, _ := th.Value.Object.Get(key("name"))
		return nm.Primitive.Str
	}
	if _, err = m.Call(src, []LiveValue{n(5)}); thrown(err) != "TypeError" {
		t.Fatal("non-callable")
	}
	if _, err = m.Call(LivePrimitive(Null()), []LiveValue{{Object: id}}); thrown(err) != "TypeError" {
		t.Fatal("null receiver")
	}
	// mutate-grow: length captured up front -> result length 2
	grow, _ := r.newArray([]LiveValue{n(1), n(2)})
	push, _ := r.ArrayPrototype.Get(key("push"))
	adder, _ := r.NativeFunction("", 1, false, func(_ LiveValue, a []LiveValue) (LiveValue, error) {
		if _, err := liveInvoke(push, grow, []LiveValue{n(9)}); err != nil {
			return LiveValue{}, err
		}
		return a[0], nil
	})
	gr, err := m.Call(grow, []LiveValue{{Object: adder}})
	if err != nil {
		t.Fatal(err)
	}
	gl, _ := gr.Object.Get(key("length"))
	if gl.Primitive.Num != 2 {
		t.Fatalf("mutate-grow len %v", gl.Primitive.Num)
	}
}
