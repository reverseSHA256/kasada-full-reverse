package vm

import (
	"fmt"
	"math"
	"strconv"
)

// Fixed buffers and Uint8 views retain shared storage identity. Resizable,
// detached and shared buffers, the other element types and arbitrary newTarget
// are separate runtime boundaries; no external JavaScript executor is used.
type LiveArrayBuffer struct {
	*LiveOrdinaryObject
	data []byte
}
type LiveUint8Array struct {
	*LiveOrdinaryObject
	buffer         *LiveArrayBuffer
	offset, length int
	// clamped selects Uint8ClampedArray semantics: a saturating,
	// half-to-even store instead of Uint8Array's modulo one, and a different
	// constructor name and Symbol.toStringTag brand. See liveuint8clamped.go.
	clamped bool
}

func liveNumericIndex(key LiveValue) (float64, bool) {
	if key.Symbol != nil || key.Object != nil || key.Primitive.Kind != KindString {
		return 0, false
	}
	s := key.Primitive.Str
	if s == "-0" {
		return math.Copysign(0, -1), true
	}
	n := toNumber(String(s))
	return n, toString(Number(n)) == s
}
func (a *LiveUint8Array) validIndex(n float64) bool {
	return !math.IsNaN(n) && !math.Signbit(n) && n < float64(a.length) && math.Trunc(n) == n
}
func (a *LiveUint8Array) bytes() []byte { return a.buffer.data[a.offset : a.offset+a.length] }
func (a *LiveUint8Array) OwnProperty(key LiveValue) (LiveProperty, bool, error) {
	if n, canonical := liveNumericIndex(key); canonical {
		if !a.validIndex(n) {
			return LiveProperty{}, false, nil
		}
		return LiveProperty{Value: LivePrimitive(Number(float64(a.bytes()[int(n)]))), Writable: true, Enumerable: true, Configurable: true}, true, nil
	}
	return a.LiveOrdinaryObject.OwnProperty(key)
}
func (a *LiveUint8Array) Get(key LiveValue) (LiveValue, error) {
	key, err := a.Coercion.ToPropertyKey(key)
	if err != nil {
		return LiveValue{}, err
	}
	return a.GetWithReceiver(key, LiveValue{Object: a})
}
func (a *LiveUint8Array) GetWithReceiver(key, receiver LiveValue) (LiveValue, error) {
	if n, canonical := liveNumericIndex(key); canonical {
		if !a.validIndex(n) {
			return LivePrimitive(Undefined()), nil
		}
		return LivePrimitive(Number(float64(a.bytes()[int(n)]))), nil
	}
	return a.LiveOrdinaryObject.GetWithReceiver(key, receiver)
}
func (a *LiveUint8Array) Has(key LiveValue) (bool, error) {
	key, err := a.Coercion.ToPropertyKey(key)
	if err != nil {
		return false, err
	}
	if n, canonical := liveNumericIndex(key); canonical {
		return a.validIndex(n), nil
	}
	return a.LiveOrdinaryObject.Has(key)
}
func (a *LiveUint8Array) Set(key, value LiveValue) error {
	key, err := a.Coercion.ToPropertyKey(key)
	if err != nil {
		return err
	}
	_, err = a.SetWithReceiver(key, value, LiveValue{Object: a})
	return err
}
func (a *LiveUint8Array) SetWithReceiver(key, value, receiver LiveValue) (bool, error) {
	if n, canonical := liveNumericIndex(key); canonical {
		if receiver.Object == a {
			v, err := a.Coercion.ToNumber(value)
			if err != nil {
				return false, err
			}
			if a.validIndex(n) {
				a.storeByte(int(n), v)
			}
			return true, nil
		}
		if a.validIndex(n) {
			return liveSetDataOnReceiver(key, value, receiver)
		}
	}
	return a.LiveOrdinaryObject.SetWithReceiver(key, value, receiver)
}
func (a *LiveUint8Array) DefineOwnProperty(key LiveValue, d LiveProperty) (bool, error) {
	u := LivePropertyUpdate{Property: d, HasEnumerable: true, HasConfigurable: true}
	if d.Accessor {
		u.HasGetter, u.HasSetter = true, true
	} else {
		u.HasValue, u.HasWritable = true, true
	}
	return a.DefinePropertyDescriptor(key, u)
}
func (a *LiveUint8Array) DefinePropertyDescriptor(key LiveValue, u LivePropertyUpdate) (bool, error) {
	if n, canonical := liveNumericIndex(key); canonical {
		if !a.validIndex(n) || u.HasGetter || u.HasSetter || u.HasConfigurable && !u.Property.Configurable || u.HasEnumerable && !u.Property.Enumerable || u.HasWritable && !u.Property.Writable {
			return false, nil
		}
		if u.HasValue {
			v, err := a.Coercion.ToNumber(u.Property.Value)
			if err != nil {
				return false, err
			}
			if a.validIndex(n) {
				a.storeByte(int(n), v)
			}
		}
		return true, nil
	}
	return liveApplyPropertyUpdate(a.LiveOrdinaryObject, key, u)
}
func (a *LiveUint8Array) Delete(key LiveValue) (bool, error) {
	key, err := a.Coercion.ToPropertyKey(key)
	if err != nil {
		return false, err
	}
	if n, canonical := liveNumericIndex(key); canonical {
		return !a.validIndex(n), nil
	}
	return a.LiveOrdinaryObject.Delete(key)
}
func (a *LiveUint8Array) OrdinaryOwnKeys() ([]LiveValue, error) {
	keys := make([]LiveValue, 0, a.length)
	for i := 0; i < a.length; i++ {
		keys = append(keys, LivePrimitive(String(strconv.Itoa(i))))
	}
	extra, err := a.LiveOrdinaryObject.OrdinaryOwnKeys()
	return append(keys, extra...), err
}
func (a *LiveUint8Array) OrdinaryOwnEnumerable(key LiveValue) (bool, bool, error) {
	d, exists, err := a.OwnProperty(key)
	return exists, d.Enumerable, err
}

func (r *LiveCoreRealm) binaryIndex(value LiveValue) (int, error) {
	n, err := r.Coercion.ToNumber(value)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(n) {
		n = 0
	}
	n = math.Trunc(n)
	if n < 0 || n > 9007199254740991 {
		return 0, r.Coercion.rangeError("invalid binary length or offset")
	}
	if n > float64(liveArgumentLimit(r.ArgumentLimit)) {
		return 0, fmt.Errorf("binary allocation exceeds configured byte limit")
	}
	return int(n), nil
}
func (r *LiveCoreRealm) newBuffer(length int) (*LiveArrayBuffer, error) {
	if length < 0 || length > liveArgumentLimit(r.ArgumentLimit) {
		return nil, fmt.Errorf("buffer allocation exceeds configured byte limit")
	}
	o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ArrayBufferPrototype}, r.Coercion)
	if err != nil {
		return nil, err
	}
	b := &LiveArrayBuffer{LiveOrdinaryObject: o, data: make([]byte, length)}
	o.identity = b
	return b, nil
}
func (r *LiveCoreRealm) newUint8View(b *LiveArrayBuffer, offset, length int) (*LiveUint8Array, error) {
	if offset < 0 || length < 0 || offset > len(b.data) || length > len(b.data)-offset {
		return nil, r.Coercion.rangeError("invalid byte view range")
	}
	o, err := NewLiveOrdinaryObject(LiveValue{Object: r.Uint8ArrayPrototype}, r.Coercion)
	if err != nil {
		return nil, err
	}
	a := &LiveUint8Array{LiveOrdinaryObject: o, buffer: b, offset: offset, length: length}
	o.identity = a
	return a, nil
}
func (r *LiveCoreRealm) uint8Values(values []LiveValue) (LiveValue, error) {
	b, err := r.newBuffer(len(values))
	if err != nil {
		return LiveValue{}, err
	}
	a, err := r.newUint8View(b, 0, len(values))
	if err != nil {
		return LiveValue{}, err
	}
	for i, v := range values {
		n, err := r.Coercion.ToNumber(v)
		if err != nil {
			return LiveValue{}, err
		}
		b.data[i] = byte(toUint32(n))
	}
	return LiveValue{Object: a}, nil
}
func (r *LiveCoreRealm) constructUint8(args []LiveValue) (LiveValue, error) {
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
		a, err := r.newUint8View(b, 0, length)
		return LiveValue{Object: a}, err
	}
	if source, ok := value.Object.(*LiveUint8Array); ok {
		b, err := r.newBuffer(source.length)
		if err != nil {
			return LiveValue{}, err
		}
		copy(b.data, source.bytes())
		a, err := r.newUint8View(b, 0, source.length)
		return LiveValue{Object: a}, err
	}
	if b, ok := value.Object.(*LiveArrayBuffer); ok {
		offset, err := r.binaryIndex(liveArgument(args, 1))
		if err != nil {
			return LiveValue{}, err
		}
		length := -1
		if liveDefined(liveArgument(args, 2)) {
			length, err = r.binaryIndex(args[2])
			if err != nil {
				return LiveValue{}, err
			}
		}
		if offset > len(b.data) {
			return LiveValue{}, r.Coercion.rangeError("view offset exceeds buffer")
		}
		if length < 0 {
			length = len(b.data) - offset
		}
		a, err := r.newUint8View(b, offset, length)
		return LiveValue{Object: a}, err
	}
	iterator, err := value.Object.Get(LiveIteratorKey())
	if err != nil {
		return LiveValue{}, err
	}
	if !liveNullish(iterator) {
		if !liveIsCallable(iterator) {
			return LiveValue{}, r.Coercion.typeError("iterator method is not callable")
		}
		it, err := liveInvoke(iterator, value, nil)
		if err != nil {
			return LiveValue{}, err
		}
		if it.Object == nil {
			return LiveValue{}, r.Coercion.typeError("iterator is not an object")
		}
		next, err := it.Object.Get(LivePrimitive(String("next")))
		if err != nil {
			return LiveValue{}, err
		}
		values := []LiveValue{}
		for {
			step, err := liveInvoke(next, it, nil)
			if err != nil {
				return LiveValue{}, err
			}
			if step.Object == nil {
				return LiveValue{}, r.Coercion.typeError("iterator result is not an object")
			}
			done, err := step.Object.Get(LivePrimitive(String("done")))
			if err != nil {
				return LiveValue{}, err
			}
			if liveTruthy(done) {
				break
			}
			v, err := step.Object.Get(LivePrimitive(String("value")))
			if err != nil {
				return LiveValue{}, err
			}
			if len(values) >= liveArgumentLimit(r.ArgumentLimit) {
				return LiveValue{}, fmt.Errorf("iterator exceeds configured element limit")
			}
			values = append(values, v)
		}
		return r.uint8Values(values)
	}
	length, err := r.lengthOf(value.Object)
	if err != nil {
		return LiveValue{}, err
	}
	if length > float64(liveArgumentLimit(r.ArgumentLimit)) {
		return LiveValue{}, fmt.Errorf("typed array exceeds configured element limit")
	}
	b, err := r.newBuffer(int(length))
	if err != nil {
		return LiveValue{}, err
	}
	a, err := r.newUint8View(b, 0, int(length))
	if err != nil {
		return LiveValue{}, err
	}
	for i := 0; i < int(length); i++ {
		v, err := value.Object.Get(LivePrimitive(String(strconv.Itoa(i))))
		if err != nil {
			return LiveValue{}, err
		}
		n, err := r.Coercion.ToNumber(v)
		if err != nil {
			return LiveValue{}, err
		}
		b.data[i] = byte(toUint32(n))
	}
	return LiveValue{Object: a}, nil
}
func (r *LiveCoreRealm) typedSpecies(a *LiveUint8Array, args []LiveValue, minimum int) (*LiveUint8Array, error) {
	constructor, err := a.Get(LivePrimitive(String("constructor")))
	if err != nil {
		return nil, err
	}
	if liveDefined(constructor) {
		if constructor.Object == nil {
			return nil, r.Coercion.typeError("typed array constructor must be object")
		}
		constructor, err = constructor.Object.Get(LiveSpeciesKey())
		if err != nil {
			return nil, err
		}
	}
	if liveNullish(constructor) {
		constructor = LiveValue{Object: r.Uint8Array}
	}
	if !liveIsConstructor(constructor) {
		return nil, r.Coercion.typeError("typed array species is not a constructor")
	}
	v, err := constructor.Object.(LiveConstructable).Construct(args)
	if err != nil {
		return nil, err
	}
	result, ok := v.Object.(*LiveUint8Array)
	if !ok {
		return nil, fmt.Errorf("typed array species result requires supported typed-array slots")
	}
	if result.length < minimum {
		return nil, r.Coercion.typeError("species result is too short")
	}
	return result, nil
}
func (r *LiveCoreRealm) typedMethod(name string, this LiveValue, args []LiveValue) (LiveValue, error) {
	if view, ok := this.Object.(*LiveTypedView); ok {
		return r.typedViewMethod(name, view, args)
	}
	a, ok := this.Object.(*LiveUint8Array)
	if !ok {
		return LiveValue{}, r.Coercion.typeError("typed-array method receiver lacks slots")
	}
	if name == "set" {
		offset, err := r.Coercion.ToNumber(liveArgument(args, 1))
		if err != nil {
			return LiveValue{}, err
		}
		if math.IsNaN(offset) {
			offset = 0
		}
		offset = math.Trunc(offset)
		if offset < 0 {
			return LiveValue{}, r.Coercion.rangeError("negative set offset")
		}
		source, err := r.ToObject(liveArgument(args, 0))
		if err != nil {
			return LiveValue{}, err
		}
		length := 0.0
		if typed, ok := source.Object.(*LiveUint8Array); ok {
			length = float64(typed.length)
		} else {
			length, err = r.lengthOf(source.Object)
			if err != nil {
				return LiveValue{}, err
			}
		}
		if offset+length > float64(a.length) {
			return LiveValue{}, r.Coercion.rangeError("source exceeds destination")
		}
		if typed, ok := source.Object.(*LiveUint8Array); ok {
			snapshot := append([]byte{}, typed.bytes()...)
			copy(a.bytes()[int(offset):], snapshot)
		} else {
			for i := 0; i < int(length); i++ {
				v, err := source.Object.Get(LivePrimitive(String(strconv.Itoa(i))))
				if err != nil {
					return LiveValue{}, err
				}
				n, err := r.Coercion.ToNumber(v)
				if err != nil {
					return LiveValue{}, err
				}
				a.bytes()[int(offset)+i] = byte(toUint32(n))
			}
		}
		return LivePrimitive(Undefined()), nil
	}
	value := byte(0)
	startArg, endArg := liveArgument(args, 0), liveArgument(args, 1)
	if name == "fill" {
		n, err := r.Coercion.ToNumber(startArg)
		if err != nil {
			return LiveValue{}, err
		}
		value = byte(toUint32(n))
		startArg, endArg = liveArgument(args, 1), liveArgument(args, 2)
	}
	start, err := r.relativeIndex(startArg, float64(a.length))
	if err != nil {
		return LiveValue{}, err
	}
	end := float64(a.length)
	if liveDefined(endArg) {
		end, err = r.relativeIndex(endArg, float64(a.length))
		if err != nil {
			return LiveValue{}, err
		}
	}
	count := int(math.Max(end-start, 0))
	if name == "fill" {
		for i := int(start); i < int(end); i++ {
			a.bytes()[i] = value
		}
		return this, nil
	}
	if name == "subarray" {
		result, err := r.typedSpecies(a, []LiveValue{{Object: a.buffer}, LivePrimitive(Number(float64(a.offset) + start)), LivePrimitive(Number(float64(count)))}, 0)
		return LiveValue{Object: result}, err
	}
	result, err := r.typedSpecies(a, []LiveValue{LivePrimitive(Number(float64(count)))}, count)
	if err != nil {
		return LiveValue{}, err
	}
	// Slice copies in order after species construction, including when a
	// custom result aliases the source buffer.
	for i := 0; i < count; i++ {
		result.bytes()[i] = a.bytes()[int(start)+i]
	}
	return LiveValue{Object: result}, nil
}

func (r *LiveCoreRealm) installBinary() error {
	var err error
	r.ArrayBufferPrototype, err = NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	r.TypedArrayPrototype, err = NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	r.Uint8ArrayPrototype, err = NewLiveOrdinaryObject(LiveValue{Object: r.TypedArrayPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	r.ArrayBuffer, err = r.NativeFunction("ArrayBuffer", 1, true, func(LiveValue, []LiveValue) (LiveValue, error) {
		return LiveValue{}, r.Coercion.typeError("ArrayBuffer requires new")
	})
	if err != nil {
		return err
	}
	r.ArrayBuffer.construct = func(args []LiveValue) (LiveValue, error) {
		length, err := r.binaryIndex(liveArgument(args, 0))
		if err != nil {
			return LiveValue{}, err
		}
		if options := liveArgument(args, 1); options.Object != nil {
			max, err := options.Object.Get(LivePrimitive(String("maxByteLength")))
			if err != nil {
				return LiveValue{}, err
			}
			if liveDefined(max) {
				return LiveValue{}, fmt.Errorf("resizable ArrayBuffer requires resize/detachment semantics")
			}
		}
		b, err := r.newBuffer(length)
		return LiveValue{Object: b}, err
	}
	r.Uint8Array, err = r.NativeFunction("Uint8Array", 3, true, func(LiveValue, []LiveValue) (LiveValue, error) {
		return LiveValue{}, r.Coercion.typeError("Uint8Array requires new")
	})
	if err != nil {
		return err
	}
	r.Uint8Array.construct = r.constructUint8
	getter := func(owner LiveOwnPropertyObject, key LiveValue, name string, body func(LiveValue, []LiveValue) (LiveValue, error)) error {
		f, err := r.NativeFunction(name, 0, false, body)
		if err != nil {
			return err
		}
		_, err = owner.DefineOwnProperty(key, LiveProperty{Accessor: true, Getter: LiveValue{Object: f}, Configurable: true})
		return err
	}
	for _, item := range []struct {
		name      string
		f         *LiveFunction
		prototype *LiveOrdinaryObject
	}{{"ArrayBuffer", r.ArrayBuffer, r.ArrayBufferPrototype}, {"Uint8Array", r.Uint8Array, r.Uint8ArrayPrototype}} {
		if _, err = item.f.DefineOwnProperty(LivePrimitive(String("prototype")), LiveProperty{Value: LiveValue{Object: item.prototype}}); err != nil {
			return err
		}
		if err = r.define(item.prototype, "constructor", LiveValue{Object: item.f}); err != nil {
			return err
		}
		if err = r.define(r.Global, item.name, LiveValue{Object: item.f}); err != nil {
			return err
		}
		if err = getter(item.f, LiveSpeciesKey(), "get [Symbol.species]", func(this LiveValue, _ []LiveValue) (LiveValue, error) { return this, nil }); err != nil {
			return err
		}
	}
	if err = getter(r.ArrayBufferPrototype, LivePrimitive(String("byteLength")), "get byteLength", func(this LiveValue, _ []LiveValue) (LiveValue, error) {
		b, ok := this.Object.(*LiveArrayBuffer)
		if !ok {
			return LiveValue{}, r.Coercion.typeError("ArrayBuffer byteLength receiver")
		}
		return LivePrimitive(Number(float64(len(b.data)))), nil
	}); err != nil {
		return err
	}
	if _, err = r.ArrayBufferPrototype.DefineOwnProperty(LiveToStringTagKey(), LiveProperty{Value: LivePrimitive(String("ArrayBuffer")), Configurable: true}); err != nil {
		return err
	}
	for _, key := range []string{"length", "byteLength", "byteOffset", "buffer"} {
		if err = getter(r.TypedArrayPrototype, LivePrimitive(String(key)), "get "+key, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
			if view, isView := this.Object.(*LiveTypedView); isView {
				switch key {
				case "buffer":
					return LiveValue{Object: view.buffer}, nil
				case "byteOffset":
					return LivePrimitive(Number(float64(view.offset))), nil
				case "byteLength":
					return LivePrimitive(Number(float64(view.length * view.kind.size))), nil
				default:
					return LivePrimitive(Number(float64(view.length))), nil
				}
			}
			a, ok := this.Object.(*LiveUint8Array)
			if !ok {
				return LiveValue{}, r.Coercion.typeError("typed array accessor receiver")
			}
			switch key {
			case "buffer":
				return LiveValue{Object: a.buffer}, nil
			case "byteOffset":
				return LivePrimitive(Number(float64(a.offset))), nil
			default:
				return LivePrimitive(Number(float64(a.length))), nil
			}
		}); err != nil {
			return err
		}
	}
	if err = getter(r.TypedArrayPrototype, LiveToStringTagKey(), "get [Symbol.toStringTag]", func(this LiveValue, _ []LiveValue) (LiveValue, error) {
		a, ok := this.Object.(*LiveUint8Array)
		if !ok {
			return LivePrimitive(Undefined()), nil
		}
		// The brand is per TYPE, not per prototype: this accessor lives on the
		// shared %TypedArray%.prototype, so a clamped view reaches it too and a
		// hardcoded "Uint8Array" would mislabel it.
		return LivePrimitive(String(a.kindName())), nil
	}); err != nil {
		return err
	}
	for _, owner := range []LiveOwnPropertyObject{r.Uint8Array, r.Uint8ArrayPrototype} {
		if _, err = owner.DefineOwnProperty(LivePrimitive(String("BYTES_PER_ELEMENT")), LiveProperty{Value: LivePrimitive(Number(1))}); err != nil {
			return err
		}
	}
	for _, name := range []string{"set", "subarray", "slice", "fill"} {
		length := 2.0
		if name == "fill" {
			length = 1
		}
		f, err := r.NativeFunction(name, length, false, func(this LiveValue, args []LiveValue) (LiveValue, error) { return r.typedMethod(name, this, args) })
		if err != nil {
			return err
		}
		if err = r.define(r.TypedArrayPrototype, name, LiveValue{Object: f}); err != nil {
			return err
		}
	}
	slice, err := r.NativeFunction("slice", 2, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
		b, ok := this.Object.(*LiveArrayBuffer)
		if !ok {
			return LiveValue{}, r.Coercion.typeError("ArrayBuffer slice receiver")
		}
		start, err := r.relativeIndex(liveArgument(args, 0), float64(len(b.data)))
		if err != nil {
			return LiveValue{}, err
		}
		end := float64(len(b.data))
		if liveDefined(liveArgument(args, 1)) {
			end, err = r.relativeIndex(args[1], float64(len(b.data)))
			if err != nil {
				return LiveValue{}, err
			}
		}
		count := int(math.Max(end-start, 0))
		constructor, err := b.Get(LivePrimitive(String("constructor")))
		if err != nil {
			return LiveValue{}, err
		}
		if liveDefined(constructor) {
			if constructor.Object == nil {
				return LiveValue{}, r.Coercion.typeError("buffer constructor must be object")
			}
			constructor, err = constructor.Object.Get(LiveSpeciesKey())
			if err != nil {
				return LiveValue{}, err
			}
		}
		if liveNullish(constructor) {
			constructor = LiveValue{Object: r.ArrayBuffer}
		}
		if !liveIsConstructor(constructor) {
			return LiveValue{}, r.Coercion.typeError("buffer species is not a constructor")
		}
		v, err := constructor.Object.(LiveConstructable).Construct([]LiveValue{LivePrimitive(Number(float64(count)))})
		if err != nil {
			return LiveValue{}, err
		}
		result, ok := v.Object.(*LiveArrayBuffer)
		if !ok || result == b || len(result.data) < count {
			return LiveValue{}, r.Coercion.typeError("invalid buffer species result")
		}
		copy(result.data, b.data[int(start):int(start)+count])
		return v, nil
	})
	if err != nil {
		return err
	}
	if err = r.define(r.ArrayBufferPrototype, "slice", LiveValue{Object: slice}); err != nil {
		return err
	}
	isView, err := r.NativeFunction("isView", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		_, ok := liveArgument(args, 0).Object.(*LiveUint8Array)
		return LivePrimitive(Bool(ok)), nil
	})
	if err != nil {
		return err
	}
	if err = r.define(r.ArrayBuffer, "isView", LiveValue{Object: isView}); err != nil {
		return err
	}
	// Uint8ClampedArray installs last: it hangs off %TypedArray%.prototype and
	// reuses the accessors defined above.
	return r.installUint8Clamped()
}

// NewUint8ArrayBytes builds a Uint8Array over a fresh buffer holding data.
// Used by declared async hosts (e.g. crypto.subtle.digest) to return bytes.
func (r *LiveCoreRealm) NewUint8ArrayBytes(data []byte) (LiveValue, error) {
	b, err := r.newBuffer(len(data))
	if err != nil {
		return LiveValue{}, err
	}
	copy(b.data, data)
	view, err := r.newUint8View(b, 0, len(data))
	if err != nil {
		return LiveValue{}, err
	}
	return LiveValue{Object: view}, nil
}

// NewArrayBufferBytes builds an ArrayBuffer holding data.
func (r *LiveCoreRealm) NewArrayBufferBytes(data []byte) (LiveValue, error) {
	b, err := r.newBuffer(len(data))
	if err != nil {
		return LiveValue{}, err
	}
	copy(b.data, data)
	return LiveValue{Object: b}, nil
}

// typedViewMethod is slice/subarray/fill/set for the multi-byte views. The
// audio fingerprint reads getChannelData(0).slice(4500, 5000) from a
// Float32Array; the Uint8Array-only path threw "receiver lacks slots" and the
// collector timed out (decrypted real body row 228, §11.72).
func (r *LiveCoreRealm) typedViewMethod(name string, view *LiveTypedView, args []LiveValue) (LiveValue, error) {
	length := float64(view.length)
	bounds := func() (int, int, error) {
		start, err := r.relativeIndex(liveArgument(args, 0), length)
		if err != nil {
			return 0, 0, err
		}
		end := length
		if liveDefined(liveArgument(args, 1)) {
			if end, err = r.relativeIndex(args[1], length); err != nil {
				return 0, 0, err
			}
		}
		if end < start {
			end = start
		}
		return int(start), int(end), nil
	}
	proto, err := view.GetPrototypeOf()
	if err != nil {
		return LiveValue{}, err
	}
	prototype, _ := proto.Object.(*LiveOrdinaryObject)
	switch name {
	case "slice", "subarray":
		start, end, err := bounds()
		if err != nil {
			return LiveValue{}, err
		}
		object, err := NewLiveOrdinaryObject(LiveValue{Object: prototype}, r.Coercion)
		if err != nil {
			return LiveValue{}, err
		}
		if name == "subarray" {
			sub := &LiveTypedView{LiveOrdinaryObject: object, buffer: view.buffer,
				offset: view.offset + start*view.kind.size, length: end - start, kind: view.kind}
			return LiveValue{Object: sub}, nil
		}
		buffer, err := r.newBuffer((end - start) * view.kind.size)
		if err != nil {
			return LiveValue{}, err
		}
		copy(buffer.data, view.bytes()[start*view.kind.size:end*view.kind.size])
		copied := &LiveTypedView{LiveOrdinaryObject: object, buffer: buffer, length: end - start, kind: view.kind}
		return LiveValue{Object: copied}, nil
	case "fill":
		value, err := r.Coercion.ToNumber(liveArgument(args, 0))
		if err != nil {
			return LiveValue{}, err
		}
		args = args[min(1, len(args)):]
		start, end, err := bounds()
		if err != nil {
			return LiveValue{}, err
		}
		for i := start; i < end; i++ {
			view.writeElement(i, value)
		}
		return LiveValue{Object: view}, nil
	}
	return LiveValue{}, r.Coercion.typeError(name + " is not supported on " + view.kind.name)
}

// installTypedArrayIterationMethods gives %TypedArray%.prototype the
// reductions and searches whose results do not depend on the receiver type.
// They reuse the generic Array.prototype algorithms over length/index (same
// observable reads for a typed array), after a typed-array brand check. The
// audio fingerprint does slice(4500, 5000).reduce(...), which read
// undefined (decrypted real body row 228, §11.72). map/filter/slice that must
// return typed arrays are not delegated.
func (r *LiveCoreRealm) installTypedArrayIterationMethods() error {
	if r.TypedArrayPrototype == nil {
		return nil
	}
	for _, name := range []string{"reduce", "reduceRight", "forEach", "every", "some",
		"indexOf", "lastIndexOf", "includes", "find", "findIndex", "findLast", "findLastIndex"} {
		if has, _ := r.TypedArrayPrototype.Has(LivePrimitive(String(name))); has {
			if own, _, _ := r.TypedArrayPrototype.OwnProperty(LivePrimitive(String(name))); own.Value.Object != nil {
				continue
			}
		}
		method := name
		generic, err := r.ArrayPrototype.Get(LivePrimitive(String(method)))
		if err != nil || generic.Object == nil {
			continue
		}
		length := 1.0
		if l, err := generic.Object.Get(LivePrimitive(String("length"))); err == nil && l.Primitive.Kind == KindNumber {
			length = l.Primitive.Num
		}
		f, err := r.NativeFunction(method, length, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			switch this.Object.(type) {
			case *LiveTypedView, *LiveUint8Array:
			default:
				return LiveValue{}, r.Coercion.typeError("this is not a typed array.")
			}
			return liveInvoke(generic, this, args)
		})
		if err != nil {
			return err
		}
		if err = r.define(r.TypedArrayPrototype, method, LiveValue{Object: f}); err != nil {
			return err
		}
	}
	return nil
}
