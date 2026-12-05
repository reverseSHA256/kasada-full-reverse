package vm

import "testing"

// Uint8ClampedArray must be a REAL constructor in this realm.
//
// Why this matters, and it is not completeness for its own sake: a canvas
// fingerprint reads `ctx.getImageData(...).data`, and in every browser that
// value is a Uint8ClampedArray. This realm had no Uint8ClampedArray at all —
// the name was installed as an existence-only stub that THROWS when invoked
// (cmd/kasada/live904globalsdata.go lists it; the stub installer is
// live904globalsinstall.go), and the DOM fixture handed back a plain
// Uint8Array instead. So a collector that constructs one, or that checks what
// it was given, is talking to a thrower or to the wrong type.
//
// Spec: ES2026 23.2 (TypedArray) and 7.1.11 ToUint8Clamp. Node/V8 is the
// baseline engine; the rounding rule below is the one place Uint8ClampedArray
// differs interestingly from Uint8Array, so it is tested value by value.
func TestUint8ClampedArrayConstructsAndClamps(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(f float64) LiveValue { return LivePrimitive(Number(f)) }

	global, err := r.Global.Get(str("Uint8ClampedArray"))
	if err != nil {
		t.Fatal(err)
	}
	if global.Object == nil {
		t.Fatal("Uint8ClampedArray is absent from the realm")
	}
	ctor, ok := global.Object.(*LiveFunction)
	if !ok || ctor.construct == nil {
		t.Fatalf("Uint8ClampedArray is %T and is not constructible; an existence-only stub would look like this", global.Object)
	}
	constructed, err := ctor.construct([]LiveValue{num(4)})
	if err != nil {
		t.Fatalf("new Uint8ClampedArray(4): %v", err)
	}
	length, err := constructed.Object.Get(str("length"))
	if err != nil {
		t.Fatal(err)
	}
	if length.Primitive.Num != 4 {
		t.Fatalf("length is %v, want 4", length.Primitive.Num)
	}

	// ToUint8Clamp, value by value. The half-to-EVEN rule is the part a
	// hand-rolled implementation gets wrong: 2.5 rounds DOWN to 2, while 1.5
	// rounds UP to 2, and 0.5 rounds down to 0.
	for _, c := range []struct {
		in   float64
		want float64
	}{
		{in: -1, want: 0}, {in: -0.6, want: 0}, {in: 0, want: 0},
		{in: 0.5, want: 0}, {in: 1.5, want: 2}, {in: 2.5, want: 2}, {in: 3.5, want: 4},
		{in: 254.5, want: 254}, {in: 255, want: 255}, {in: 255.5, want: 255}, {in: 256, want: 255},
		{in: 1e9, want: 255}, {in: 17.2, want: 17}, {in: 17.8, want: 18},
	} {
		if err = constructed.Object.Set(str("0"), num(c.in)); err != nil {
			t.Fatalf("store %v: %v", c.in, err)
		}
		got, err := constructed.Object.Get(str("0"))
		if err != nil {
			t.Fatal(err)
		}
		if got.Primitive.Num != c.want {
			t.Errorf("storing %v read back %v, want %v", c.in, got.Primitive.Num, c.want)
		}
	}
	// NaN clamps to zero, which a plain uint32 conversion also happens to do —
	// asserted so a later refactor cannot lose it silently.
	if err = constructed.Object.Set(str("1"), num(liveCanonicalNaN())); err != nil {
		t.Fatal(err)
	}
	got, err := constructed.Object.Get(str("1"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Primitive.Num != 0 {
		t.Errorf("storing NaN read back %v, want 0", got.Primitive.Num)
	}
}

// Uint8Array must keep its OWN modulo semantics. The clamped store is a new
// path and the risk is that it was applied to both.
func TestUint8ArrayKeepsModuloStore(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(f float64) LiveValue { return LivePrimitive(Number(f)) }
	plain, err := r.NewUint8ArrayBytes([]byte{0, 0})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ in, want float64 }{{in: 256, want: 0}, {in: -1, want: 255}, {in: 300, want: 44}} {
		if err = plain.Object.Set(str("0"), num(c.in)); err != nil {
			t.Fatal(err)
		}
		got, err := plain.Object.Get(str("0"))
		if err != nil {
			t.Fatal(err)
		}
		if got.Primitive.Num != c.want {
			t.Errorf("Uint8Array storing %v read back %v, want %v (modulo, not clamped)", c.in, got.Primitive.Num, c.want)
		}
	}
}

// The two types must be DISTINGUISHABLE, because that is what a fingerprint
// reads: the brand through Symbol.toStringTag, the constructor name, and a
// prototype that is not Uint8Array's but still inherits the shared
// %TypedArray%.prototype.
func TestUint8ClampedArrayIsDistinguishableFromUint8Array(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }

	clamped, err := r.NewUint8ClampedArrayBytes([]byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := r.NewUint8ArrayBytes([]byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		value LiveValue
		want  string
	}{{name: "clamped", value: clamped, want: "Uint8ClampedArray"}, {name: "plain", value: plain, want: "Uint8Array"}} {
		tag, err := c.value.Object.Get(LiveToStringTagKey())
		if err != nil {
			t.Fatal(err)
		}
		if tag.Primitive.Str != c.want {
			t.Errorf("%s toStringTag is %q, want %q", c.name, tag.Primitive.Str, c.want)
		}
		constructor, err := c.value.Object.Get(str("constructor"))
		if err != nil {
			t.Fatal(err)
		}
		if constructor.Object == nil {
			t.Fatalf("%s has no constructor", c.name)
		}
		name, err := constructor.Object.Get(str("name"))
		if err != nil {
			t.Fatal(err)
		}
		if name.Primitive.Str != c.want {
			t.Errorf("%s constructor.name is %q, want %q", c.name, name.Primitive.Str, c.want)
		}
	}
	// Distinct prototypes, shared %TypedArray%.prototype behind them.
	if r.Uint8ClampedArrayPrototype == r.Uint8ArrayPrototype {
		t.Fatal("Uint8ClampedArray.prototype is Uint8Array.prototype")
	}
	if got := r.Uint8ClampedArrayPrototype.prototype.Object; got != r.TypedArrayPrototype {
		t.Fatalf("Uint8ClampedArray.prototype does not inherit %%TypedArray%%.prototype (got %v)", got)
	}
	// The shared accessors must answer for a clamped view too; they are
	// installed once on %TypedArray%.prototype and type-assert the view.
	for _, key := range []string{"length", "byteLength", "byteOffset"} {
		value, err := clamped.Object.Get(str(key))
		if err != nil {
			t.Fatalf("clamped.%s: %v", key, err)
		}
		want := 3.0
		if key == "byteOffset" {
			want = 0
		}
		if value.Primitive.Num != want {
			t.Errorf("clamped.%s is %v, want %v", key, value.Primitive.Num, want)
		}
	}
}
