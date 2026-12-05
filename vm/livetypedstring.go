package vm

import (
	"fmt"
	"strconv"
)

// %TypedArray%.prototype.join and .toString. The 904 program stringifies a
// Uint8Array of fingerprint bytes, so without these the realm produced
// "[object Uint8Array]" where V8 produces the joined numbers. Observed in Node
// (baseline) and goja (vm/testdata/livetypedstring-original.json):
//
//   - the typed prototype's toString is the SAME function object as
//     Array.prototype.toString, so the two are shared, not duplicated;
//   - join is its own function with length 1 and validates its receiver, so
//     calling it on a plain array throws a TypeError;
//   - an undefined separator means ",", any other value is ToString-ed, and a
//     Symbol separator throws.
func (r *LiveCoreRealm) typedArrayJoin(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	array, ok := receiver.Object.(*LiveUint8Array)
	if !ok {
		return LiveValue{}, r.Coercion.typeError(liveIncompatibleReceiver("%TypedArray%.prototype.join", r, receiver))
	}
	separator := ","
	if sep := liveArgument(args, 0); !(sep.Object == nil && sep.Symbol == nil && sep.Primitive.Kind == KindUndefined) {
		text, err := r.Coercion.ToString(sep)
		if err != nil {
			return LiveValue{}, err
		}
		separator = text
	}
	units := []uint16{}
	for index := 0; index < array.length; index++ {
		if index > 0 {
			units = append(units, UTF16Units(separator)...)
		}
		element, err := array.Get(LivePrimitive(String(strconv.Itoa(index))))
		if err != nil {
			return LiveValue{}, err
		}
		if element.Object == nil && element.Symbol == nil && element.Primitive.Kind == KindUndefined {
			continue
		}
		text, err := r.Coercion.ToString(element)
		if err != nil {
			return LiveValue{}, err
		}
		units = append(units, UTF16Units(text)...)
	}
	return LivePrimitive(String(UTF16String(units))), nil
}

func (r *LiveCoreRealm) installTypedArrayStringify() error {
	join, err := r.NativeFunction("join", 1, false, r.typedArrayJoin)
	if err != nil {
		return err
	}
	if err = r.define(r.TypedArrayPrototype, "join", LiveValue{Object: join}); err != nil {
		return err
	}
	// Share Array.prototype.toString rather than installing a second function:
	// the originals report the two as the same object.
	toString, err := r.ArrayPrototype.Get(LivePrimitive(String("toString")))
	if err != nil {
		return err
	}
	if toString.Object == nil {
		return fmt.Errorf("Array.prototype.toString must exist before the typed prototype shares it")
	}
	return r.define(r.TypedArrayPrototype, "toString", toString)
}
