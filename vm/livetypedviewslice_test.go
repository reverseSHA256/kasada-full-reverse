package vm

import "testing"

// Float32Array slice/subarray/fill, against Node v24:
// a=[1,2,3,4,5]; a.slice(1,4)=[2,3,4] (Float32Array); a.subarray(-2)=[4,5];
// a.fill(9,0,1) -> [9,2,3,4,5]; a.slice(-3,-1)=[3,4].
func TestLiveFloat32SliceSubarrayFillMatchesV8(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(f float64) LiveValue { return LivePrimitive(Number(f)) }
	ctor, _ := r.Global.Get(str("Float32Array"))
	a, err := liveConstruct(ctor, []LiveValue{num(5)}, ctor)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		_ = a.Object.Set(str(string(rune('0'+i))), num(float64(i+1)))
	}
	call := func(name string, args ...LiveValue) LiveValue {
		f, _ := a.Object.Get(str(name))
		v, err := f.Object.(LiveCallable).Call(a, args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return v
	}
	values := func(v LiveValue) []float64 {
		n, _ := v.Object.Get(str("length"))
		out := []float64{}
		for i := 0; i < int(n.Primitive.Num); i++ {
			x, _ := v.Object.Get(str(string(rune('0' + i))))
			out = append(out, x.Primitive.Num)
		}
		return out
	}
	eq := func(got, want []float64) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range got {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	}
	s := call("slice", num(1), num(4))
	if !eq(values(s), []float64{2, 3, 4}) {
		t.Errorf("slice = %v", values(s))
	}
	if _, ok := s.Object.(*LiveTypedView); !ok {
		t.Errorf("slice result is %T, want Float32Array view", s.Object)
	}
	u := call("subarray", num(-2))
	call("fill", num(9), num(0), num(1))
	if !eq(values(u), []float64{4, 5}) || !eq(values(a), []float64{9, 2, 3, 4, 5}) {
		t.Errorf("subarray %v / fill %v", values(u), values(a))
	}
	if got := values(call("slice", num(-3), num(-1))); !eq(got, []float64{3, 4}) {
		t.Errorf("negative slice = %v", got)
	}
}

// reduce/indexOf/includes/some on a Float32Array, against Node v24:
// [0.5,-1.25,2] -> reduce(|x|) 3.75, indexOf(2) 2, includes(-1.25) true, some(<0) true.
func TestLiveFloat32IterationMatchesV8(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(f float64) LiveValue { return LivePrimitive(Number(f)) }
	ctor, _ := r.Global.Get(str("Float32Array"))
	a, _ := liveConstruct(ctor, []LiveValue{num(3)}, ctor)
	for i, v := range []float64{0.5, -1.25, 2} {
		_ = a.Object.Set(str(string(rune('0'+i))), num(v))
	}
	abs, _ := r.NativeFunction("", 2, false, func(_ LiveValue, x []LiveValue) (LiveValue, error) {
		v := x[1].Primitive.Num
		if v < 0 {
			v = -v
		}
		return num(x[0].Primitive.Num + v), nil
	})
	neg, _ := r.NativeFunction("", 1, false, func(_ LiveValue, x []LiveValue) (LiveValue, error) {
		return LivePrimitive(Bool(x[0].Primitive.Num < 0)), nil
	})
	call := func(name string, args ...LiveValue) LiveValue {
		f, _ := a.Object.Get(str(name))
		if f.Object == nil {
			t.Fatalf("%s missing", name)
		}
		v, err := f.Object.(LiveCallable).Call(a, args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return v
	}
	if v := call("reduce", LiveValue{Object: abs}, num(0)); v.Primitive.Num != 3.75 {
		t.Errorf("reduce = %v", v.Primitive.Num)
	}
	if v := call("indexOf", num(2)); v.Primitive.Num != 2 {
		t.Errorf("indexOf = %v", v.Primitive.Num)
	}
	if v := call("includes", num(-1.25)); !v.Primitive.Bool {
		t.Errorf("includes false")
	}
	if v := call("some", LiveValue{Object: neg}); !v.Primitive.Bool {
		t.Errorf("some false")
	}
}

// Array.prototype.some/every, against Node v24:
// [1].some(()=>true) true, [1].every(()=>false) false, [].some(...) false, [].every(...) true.
func TestLiveArraySomeEveryMatchesV8(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	constant := func(b bool) LiveValue {
		f, _ := r.NativeFunction("", 1, false, func(LiveValue, []LiveValue) (LiveValue, error) {
			return LivePrimitive(Bool(b)), nil
		})
		return LiveValue{Object: f}
	}
	array := func(n int) LiveValue {
		a, _ := NewLiveArray(LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
		for i := 0; i < n; i++ {
			_ = a.Set(str("0"), LivePrimitive(Number(1)))
		}
		return LiveValue{Object: a}
	}
	call := func(a LiveValue, name string, cb LiveValue) bool {
		f, _ := r.ArrayPrototype.Get(str(name))
		v, err := f.Object.(LiveCallable).Call(a, []LiveValue{cb})
		if err != nil {
			t.Fatal(err)
		}
		return v.Primitive.Bool
	}
	if !call(array(1), "some", constant(true)) || call(array(1), "every", constant(false)) ||
		call(array(0), "some", constant(true)) || !call(array(0), "every", constant(false)) {
		t.Fatal("some/every do not match V8")
	}
}
