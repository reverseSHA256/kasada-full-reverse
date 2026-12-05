package vm

// Uint8ClampedArray.
//
// Reversed need, not completeness: a canvas fingerprint reads
// `ctx.getImageData(x, y, w, h).data`, and in every browser that value is a
// Uint8ClampedArray. This realm had the NAME only — installed as an
// existence-only stub that throws when invoked
// (cmd/kasada/live904globalsdata.go, live904globalsinstall.go) — and
// the DOM fixture handed collectors a plain Uint8Array instead. So any
// collector that constructed one met a thrower, and any collector that
// inspected what it was given saw the wrong brand.
//
// The whole type is implemented on the existing view: %TypedArray%.prototype
// and the accessors installed on it already work for any LiveUint8Array, so
// this adds a second prototype beneath the same parent, a constructor, and the
// one semantic difference that matters.
//
// That difference is the STORE. Uint8Array stores ToUint8 (modulo 256), so
// -1 becomes 255 and 256 becomes 0. Uint8ClampedArray stores ToUint8Clamp
// (ES2026 7.1.11): out-of-range values saturate instead of wrapping, and
// exact halves round to EVEN — 1.5 to 2, but 2.5 to 2 as well. Getting that
// rounding wrong is invisible in ordinary use and wrong in a pixel readback,
// which is precisely where this type is used.
import (
	"math"
	"strconv"
)

// liveToUint8Clamp implements ES2026 7.1.11 ToUint8Clamp.
//
// Spelled out rather than folded into a one-liner because the half-to-even
// case is the part that is easy to get wrong: math.Round rounds halves AWAY
// from zero (2.5 -> 3), which is NOT this operation.
func liveToUint8Clamp(v float64) byte {
	if math.IsNaN(v) {
		return 0
	}
	if v <= 0 {
		return 0
	}
	if v >= 255 {
		return 255
	}
	down := math.Floor(v)
	switch {
	case v-down > 0.5:
		return byte(down + 1)
	case v-down < 0.5:
		return byte(down)
	}
	// Exactly .5: round to the even neighbour.
	if math.Mod(down, 2) == 0 {
		return byte(down)
	}
	return byte(down + 1)
}

// storeByte applies the store semantics of this view's own type. Both write
// paths on LiveUint8Array route through it so the two types cannot drift.
func (a *LiveUint8Array) storeByte(index int, v float64) {
	if a.clamped {
		a.bytes()[index] = liveToUint8Clamp(v)
		return
	}
	a.bytes()[index] = byte(toUint32(v))
}

// kindName is the constructor name and the Symbol.toStringTag brand, which a
// fingerprint reads through Object.prototype.toString.
func (a *LiveUint8Array) kindName() string {
	if a.clamped {
		return "Uint8ClampedArray"
	}
	return "Uint8Array"
}

// newUint8ClampedView mirrors newUint8View, with the clamped prototype and the
// clamped store flag.
func (r *LiveCoreRealm) newUint8ClampedView(b *LiveArrayBuffer, offset, length int) (*LiveUint8Array, error) {
	if offset < 0 || length < 0 || offset > len(b.data) || length > len(b.data)-offset {
		return nil, r.Coercion.rangeError("invalid byte view range")
	}
	o, err := NewLiveOrdinaryObject(LiveValue{Object: r.Uint8ClampedArrayPrototype}, r.Coercion)
	if err != nil {
		return nil, err
	}
	a := &LiveUint8Array{LiveOrdinaryObject: o, buffer: b, offset: offset, length: length, clamped: true}
	o.identity = a
	return a, nil
}

// NewUint8ClampedArrayBytes is the host entry point: it is what a canvas
// fixture hands back as `getImageData(...).data`.
func (r *LiveCoreRealm) NewUint8ClampedArrayBytes(data []byte) (LiveValue, error) {
	b, err := r.newBuffer(len(data))
	if err != nil {
		return LiveValue{}, err
	}
	copy(b.data, data)
	view, err := r.newUint8ClampedView(b, 0, len(data))
	if err != nil {
		return LiveValue{}, err
	}
	return LiveValue{Object: view}, nil
}

// constructUint8Clamped accepts the argument shapes a collector uses: a
// length, another typed array to copy, or a buffer with an optional offset and
// length. An iterable source is an explicit unimplemented boundary rather than
// a silent wrong answer, because nothing observed constructs one that way and
// a guess here would be invented behaviour.
func (r *LiveCoreRealm) constructUint8Clamped(args []LiveValue) (LiveValue, error) {
	value := liveArgument(args, 0)
	if value.Object == nil {
		length, err := r.binaryIndex(value)
		if err != nil {
			return LiveValue{}, err
		}
		b, err := r.newBuffer(length)
		if err != nil {
			return LiveValue{}, err
		}
		a, err := r.newUint8ClampedView(b, 0, length)
		return LiveValue{Object: a}, err
	}
	if source, ok := value.Object.(*LiveUint8Array); ok {
		b, err := r.newBuffer(source.length)
		if err != nil {
			return LiveValue{}, err
		}
		copy(b.data, source.bytes())
		a, err := r.newUint8ClampedView(b, 0, source.length)
		return LiveValue{Object: a}, err
	}
	if b, ok := value.Object.(*LiveArrayBuffer); ok {
		offset, err := r.binaryIndex(liveArgument(args, 1))
		if err != nil {
			return LiveValue{}, err
		}
		length := -1
		if liveDefined(liveArgument(args, 2)) {
			if length, err = r.binaryIndex(args[2]); err != nil {
				return LiveValue{}, err
			}
		}
		if offset > len(b.data) {
			return LiveValue{}, r.Coercion.rangeError("view offset exceeds buffer")
		}
		if length < 0 {
			length = len(b.data) - offset
		}
		a, err := r.newUint8ClampedView(b, offset, length)
		return LiveValue{Object: a}, err
	}
	// An array-like or iterable source: copy element by element through the
	// ordinary Get path, so another view, a plain array and an array-like
	// object all work. This used to refuse with
	// "Uint8ClampedArray from an iterable is an unimplemented boundary in this
	// realm", which was two defects in one: every browser SUPPORTS this
	// construction, and that sentence exists in none of them. The live program
	// caught it and put it in the /tl body, so this realm was shipping its own
	// diagnostic prose as a fingerprint value (remaining.md 11.13).
	lengthValue, err := r.GetProperty(value, LivePrimitive(String("length")))
	if err != nil {
		return LiveValue{}, err
	}
	count, err := r.binaryIndex(lengthValue)
	if err != nil {
		return LiveValue{}, err
	}
	buffer, err := r.newBuffer(count)
	if err != nil {
		return LiveValue{}, err
	}
	view, err := r.newUint8ClampedView(buffer, 0, count)
	if err != nil {
		return LiveValue{}, err
	}
	for i := 0; i < count; i++ {
		item, e := r.GetProperty(value, LivePrimitive(String(strconv.Itoa(i))))
		if e != nil {
			return LiveValue{}, e
		}
		number, e := r.Coercion.ToNumber(item)
		if e != nil {
			return LiveValue{}, e
		}
		// The clamped store, which is the whole point of this type.
		view.storeByte(i, number)
	}
	return LiveValue{Object: view}, nil
}

// installUint8Clamped is called at the end of installBinary, so
// %TypedArray%.prototype and its accessors already exist.
func (r *LiveCoreRealm) installUint8Clamped() error {
	var err error
	r.Uint8ClampedArrayPrototype, err = NewLiveOrdinaryObject(LiveValue{Object: r.TypedArrayPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	r.Uint8ClampedArray, err = r.NativeFunction("Uint8ClampedArray", 3, true,
		func(LiveValue, []LiveValue) (LiveValue, error) {
			return LiveValue{}, r.Coercion.typeError("Uint8ClampedArray requires new")
		})
	if err != nil {
		return err
	}
	r.Uint8ClampedArray.construct = r.constructUint8Clamped
	if _, err = r.Uint8ClampedArray.DefineOwnProperty(LivePrimitive(String("prototype")),
		LiveProperty{Value: LiveValue{Object: r.Uint8ClampedArrayPrototype}}); err != nil {
		return err
	}
	if err = r.define(r.Uint8ClampedArrayPrototype, "constructor",
		LiveValue{Object: r.Uint8ClampedArray}); err != nil {
		return err
	}
	// Chrome reports Uint8ClampedArray.prototype.BYTES_PER_ELEMENT and the same
	// on the constructor; both are 1 and non-writable.
	for _, owner := range []LiveOwnPropertyObject{r.Uint8ClampedArray, r.Uint8ClampedArrayPrototype} {
		if _, err = owner.DefineOwnProperty(LivePrimitive(String("BYTES_PER_ELEMENT")),
			LiveProperty{Value: LivePrimitive(Number(1))}); err != nil {
			return err
		}
	}
	return r.define(r.Global, "Uint8ClampedArray", LiveValue{Object: r.Uint8ClampedArray})
}
