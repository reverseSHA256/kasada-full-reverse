package vm

// The multi-byte typed array views: Int8Array, Uint16Array, Int16Array,
// Uint32Array, Int32Array, Float32Array and Float64Array.
//
// Reversed need, not completeness. These were existence-only stubs that THROW
// when invoked (cmd/kasada/live904globalsinstall.go), and the live
// program does `new Uint16Array(...)` — observed as `op 146`, construct, at
// step 713,948 of the fingerprint run. The stub threw, the program caught the
// error and then read its `.message`:
//
//	713,958  pc 119469  op 130  | object .message -> "declared existence-only
//	                              global Uint16Array was invoked"
//
// That is the defect, and it is worse than a missing feature. The message is a
// string this project invented for its own diagnostics, it exists in no
// browser, and the program feeds it straight into a fingerprint full of
// error-wording probes. 32 steps in one run have it as an operand. A realm that
// answers a detector with its own debug text is not a quiet realm.
//
// Implemented as a SEPARATE type rather than by widening LiveUint8Array, whose
// byte-indexed path is verified against the original engines and is left
// untouched. Element reads and writes follow the ES2026 integer-indexed exotic
// object: an out-of-range index reads undefined and writes are dropped, writes
// convert with the element type's own ToInt/ToUint, and the byte order is the
// platform's little-endian, as every browser on this hardware reports.
import (
	bin "encoding/binary"
	"math"
	"strconv"
)

// liveTypedViewKind describes one element type.
type liveTypedViewKind struct {
	name  string
	size  int
	float bool
	// signed selects ToIntN over ToUintN for the integer kinds.
	signed bool
}

// liveTypedViewKinds are the kinds this file installs, in the order Chrome
// declares them as globals, which is observable through
// getOwnPropertyNames(globalThis).
var liveTypedViewKinds = []liveTypedViewKind{
	{name: "Int8Array", size: 1, signed: true},
	{name: "Uint16Array", size: 2},
	{name: "Int16Array", size: 2, signed: true},
	{name: "Uint32Array", size: 4},
	{name: "Int32Array", size: 4, signed: true},
	{name: "Float32Array", size: 4, float: true},
	{name: "Float64Array", size: 8, float: true},
}

// LiveTypedView is an integer-indexed view with an element width over 1 byte.
type LiveTypedView struct {
	*LiveOrdinaryObject
	buffer *LiveArrayBuffer
	offset int
	length int
	kind   liveTypedViewKind
}

func (a *LiveTypedView) bytes() []byte {
	return a.buffer.data[a.offset : a.offset+a.length*a.kind.size]
}

// readElement decodes element i in the platform's little-endian order.
func (a *LiveTypedView) readElement(i int) float64 {
	raw := a.bytes()[i*a.kind.size : (i+1)*a.kind.size]
	switch a.kind.size {
	case 1:
		if a.kind.signed {
			return float64(int8(raw[0]))
		}
		return float64(raw[0])
	case 2:
		v := bin.LittleEndian.Uint16(raw)
		if a.kind.signed {
			return float64(int16(v))
		}
		return float64(v)
	case 4:
		v := bin.LittleEndian.Uint32(raw)
		if a.kind.float {
			return float64(math.Float32frombits(v))
		}
		if a.kind.signed {
			return float64(int32(v))
		}
		return float64(v)
	case 8:
		return math.Float64frombits(bin.LittleEndian.Uint64(raw))
	}
	return 0
}

// writeElement encodes with the element type's own conversion.
func (a *LiveTypedView) writeElement(i int, v float64) {
	raw := a.bytes()[i*a.kind.size : (i+1)*a.kind.size]
	switch a.kind.size {
	case 1:
		raw[0] = byte(toUint32(v))
	case 2:
		bin.LittleEndian.PutUint16(raw, uint16(toUint32(v)))
	case 4:
		if a.kind.float {
			bin.LittleEndian.PutUint32(raw, math.Float32bits(float32(v)))
			return
		}
		bin.LittleEndian.PutUint32(raw, toUint32(v))
	case 8:
		bin.LittleEndian.PutUint64(raw, math.Float64bits(v))
	}
}

func (a *LiveTypedView) Get(key LiveValue) (LiveValue, error) {
	k, err := a.Coercion.ToPropertyKey(key)
	if err != nil {
		return LiveValue{}, err
	}
	return a.GetWithReceiver(k, LiveValue{Object: a})
}

func (a *LiveTypedView) GetWithReceiver(key, receiver LiveValue) (LiveValue, error) {
	if n, canonical := liveNumericIndex(key); canonical {
		if n != math.Trunc(n) || math.Signbit(n) || int(n) >= a.length {
			return LivePrimitive(Undefined()), nil
		}
		return LivePrimitive(Number(a.readElement(int(n)))), nil
	}
	return a.LiveOrdinaryObject.GetWithReceiver(key, receiver)
}

func (a *LiveTypedView) Set(key, value LiveValue) error {
	k, err := a.Coercion.ToPropertyKey(key)
	if err != nil {
		return err
	}
	if n, canonical := liveNumericIndex(k); canonical {
		number, e := a.Coercion.ToNumber(value)
		if e != nil {
			return e
		}
		// An out-of-range write on an integer-indexed exotic object is
		// DROPPED, not an error and not an own property.
		if n == math.Trunc(n) && !math.Signbit(n) && int(n) < a.length {
			a.writeElement(int(n), number)
		}
		return nil
	}
	return a.LiveOrdinaryObject.Set(k, value)
}

func (a *LiveTypedView) Has(key LiveValue) (bool, error) {
	k, err := a.Coercion.ToPropertyKey(key)
	if err != nil {
		return false, err
	}
	if n, canonical := liveNumericIndex(k); canonical {
		return n == math.Trunc(n) && !math.Signbit(n) && int(n) < a.length, nil
	}
	return a.LiveOrdinaryObject.Has(k)
}

// OwnProperty is the integer-indexed [[GetOwnProperty]]: an in-range index
// is an own, writable, enumerable, configurable data property. Without it
// every index looked absent, so hole-skipping algorithms (some/every) and key
// enumeration saw an empty array.
func (a *LiveTypedView) OwnProperty(key LiveValue) (LiveProperty, bool, error) {
	k, err := a.Coercion.ToPropertyKey(key)
	if err != nil {
		return LiveProperty{}, false, err
	}
	if n, canonical := liveNumericIndex(k); canonical {
		if n != math.Trunc(n) || math.Signbit(n) || int(n) >= a.length {
			return LiveProperty{}, false, nil
		}
		return LiveProperty{Value: LivePrimitive(Number(a.readElement(int(n)))),
			Writable: true, Enumerable: true, Configurable: true}, true, nil
	}
	return a.LiveOrdinaryObject.OwnProperty(k)
}

// OrdinaryOwnKeys lists the indices, then the ordinary own keys.
func (a *LiveTypedView) OrdinaryOwnKeys() ([]LiveValue, error) {
	keys := make([]LiveValue, 0, a.length)
	for i := 0; i < a.length; i++ {
		keys = append(keys, LivePrimitive(String(strconv.Itoa(i))))
	}
	rest, err := a.LiveOrdinaryObject.OrdinaryOwnKeys()
	if err != nil {
		return nil, err
	}
	return append(keys, rest...), nil
}

// installTypedViews defines the seven constructors and their prototypes.
func (r *LiveCoreRealm) installTypedViews() error {
	if r.TypedArrayPrototype == nil || r.ArrayBuffer == nil {
		return nil
	}
	for _, kind := range liveTypedViewKinds {
		element := kind
		prototype, err := NewLiveOrdinaryObject(LiveValue{Object: r.TypedArrayPrototype}, r.Coercion)
		if err != nil {
			return err
		}
		if _, err = prototype.DefineOwnProperty(LiveToStringTagKey(),
			LiveProperty{Value: LivePrimitive(String(element.name)), Configurable: true}); err != nil {
			return err
		}
		constructor, err := r.NativeFunction(element.name, 3, true,
			func(LiveValue, []LiveValue) (LiveValue, error) {
				// Chrome's own wording for calling a typed-array constructor
				// without new, so even the refusal path says what a browser says.
				return LiveValue{}, r.Coercion.typeError("Constructor " + element.name + " requires 'new'")
			})
		if err != nil {
			return err
		}
		constructor.construct = func(args []LiveValue) (LiveValue, error) {
			return r.constructTypedView(element, prototype, args)
		}
		if _, err = constructor.DefineOwnProperty(LivePrimitive(String("prototype")),
			LiveProperty{Value: LiveValue{Object: prototype}}); err != nil {
			return err
		}
		if _, err = constructor.DefineOwnProperty(LivePrimitive(String("BYTES_PER_ELEMENT")),
			LiveProperty{Value: LivePrimitive(Number(float64(element.size)))}); err != nil {
			return err
		}
		if err = r.define(prototype, "constructor", LiveValue{Object: constructor}); err != nil {
			return err
		}
		if _, err = prototype.DefineOwnProperty(LivePrimitive(String("BYTES_PER_ELEMENT")),
			LiveProperty{Value: LivePrimitive(Number(float64(element.size)))}); err != nil {
			return err
		}
		if err = r.define(r.Global, element.name, LiveValue{Object: constructor}); err != nil {
			return err
		}
	}
	return nil
}

// constructTypedView handles the argument shapes the program uses: a length, an
// ArrayBuffer with optional offset and length, and an array-like or another
// view to copy from.
func (r *LiveCoreRealm) constructTypedView(kind liveTypedViewKind,
	prototype *LiveOrdinaryObject, args []LiveValue) (LiveValue, error) {
	first := liveArgument(args, 0)
	newView := func(buffer *LiveArrayBuffer, offset, length int) (LiveValue, error) {
		object, err := NewLiveOrdinaryObject(LiveValue{Object: prototype}, r.Coercion)
		if err != nil {
			return LiveValue{}, err
		}
		view := &LiveTypedView{LiveOrdinaryObject: object, buffer: buffer,
			offset: offset, length: length, kind: kind}
		return LiveValue{Object: view}, nil
	}
	// new X(length)
	if first.Object == nil {
		length, err := r.binaryIndex(first)
		if err != nil {
			return LiveValue{}, err
		}
		buffer, err := r.newBuffer(length * kind.size)
		if err != nil {
			return LiveValue{}, err
		}
		return newView(buffer, 0, length)
	}
	// new X(buffer[, byteOffset[, length]])
	if buffer, ok := first.Object.(*LiveArrayBuffer); ok {
		offset := 0
		if len(args) > 1 {
			n, err := r.binaryIndex(args[1])
			if err != nil {
				return LiveValue{}, err
			}
			offset = n
		}
		if offset%kind.size != 0 || offset > len(buffer.data) {
			return LiveValue{}, r.Coercion.typeError(
				"start offset of " + kind.name + " should be a multiple of " +
					strconv.Itoa(kind.size))
		}
		length := (len(buffer.data) - offset) / kind.size
		if len(args) > 2 && !liveNullish(args[2]) {
			n, err := r.binaryIndex(args[2])
			if err != nil {
				return LiveValue{}, err
			}
			length = n
		}
		if offset+length*kind.size > len(buffer.data) {
			return LiveValue{}, r.Coercion.typeError("Invalid typed array length: " +
				strconv.Itoa(length))
		}
		return newView(buffer, offset, length)
	}
	// new X(arrayLike) — copy element by element through the ordinary Get path,
	// so another view, a plain array and an array-like object all work.
	lengthValue, err := r.GetProperty(first, LivePrimitive(String("length")))
	if err != nil {
		return LiveValue{}, err
	}
	count, err := r.binaryIndex(lengthValue)
	if err != nil {
		return LiveValue{}, err
	}
	buffer, err := r.newBuffer(count * kind.size)
	if err != nil {
		return LiveValue{}, err
	}
	created, err := newView(buffer, 0, count)
	if err != nil {
		return LiveValue{}, err
	}
	view := created.Object.(*LiveTypedView)
	for i := 0; i < count; i++ {
		item, e := r.GetProperty(first, LivePrimitive(String(strconv.Itoa(i))))
		if e != nil {
			return LiveValue{}, e
		}
		number, e := r.Coercion.ToNumber(item)
		if e != nil {
			return LiveValue{}, e
		}
		view.writeElement(i, number)
	}
	return created, nil
}
