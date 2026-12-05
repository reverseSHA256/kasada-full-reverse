package vm

import "strconv"

// Array.from, observed identically in Node, goja and Frida QJS
// (evidence/2026-10-17/arrayfrom/original/): if the source has an @@iterator,
// drive the iterator protocol; otherwise treat it as array-like via
// LengthOfArrayLike and Get. A provided mapFn must be callable and is called
// with (value, index); a nullish source throws. This realm has no Set/Map, so
// those iterable sources are out of scope.
func (r *LiveCoreRealm) arrayFrom(_ LiveValue, args []LiveValue) (LiveValue, error) {
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	source := liveArgument(args, 0)
	mapFn := liveArgument(args, 1)
	thisArg := liveArgument(args, 2)
	mapping := false
	if liveDefined(mapFn) {
		if !liveIsCallable(mapFn) {
			return LiveValue{}, r.Coercion.typeError("Array.from: when provided, the second argument must be a function")
		}
		mapping = true
	}
	applyMap := func(v LiveValue, k float64) (LiveValue, error) {
		if !mapping {
			return v, nil
		}
		return liveInvoke(mapFn, thisArg, []LiveValue{v, LivePrimitive(Number(k))})
	}
	if liveNullish(source) {
		return LiveValue{}, r.Coercion.typeError("Array.from requires an array-like or iterable object, not null or undefined")
	}
	object, err := r.ToObject(source)
	if err != nil {
		return LiveValue{}, err
	}
	iteratorMethod, err := r.GetProperty(source, LiveIteratorKey())
	if err != nil {
		return LiveValue{}, err
	}
	result, err := r.newArray(nil)
	if err != nil {
		return LiveValue{}, err
	}
	out := result.Object.(*LiveArray)
	if liveIsCallable(iteratorMethod) {
		iterator, err := liveInvoke(iteratorMethod, source, nil)
		if err != nil {
			return LiveValue{}, err
		}
		if iterator.Object == nil {
			return LiveValue{}, r.Coercion.typeError("Array.from iterator is not an object")
		}
		next, err := iterator.Object.Get(str("next"))
		if err != nil {
			return LiveValue{}, err
		}
		k := float64(0)
		for {
			res, err := liveInvoke(next, iterator, nil)
			if err != nil {
				return LiveValue{}, err
			}
			if res.Object == nil {
				return LiveValue{}, r.Coercion.typeError("Array.from iterator result is not an object")
			}
			done, err := res.Object.Get(str("done"))
			if err != nil {
				return LiveValue{}, err
			}
			if liveTruthy(done) {
				break
			}
			value, err := res.Object.Get(str("value"))
			if err != nil {
				return LiveValue{}, err
			}
			mapped, err := applyMap(value, k)
			if err != nil {
				return LiveValue{}, err
			}
			if err = out.Set(str(strconv.FormatFloat(k, 'f', 0, 64)), mapped); err != nil {
				return LiveValue{}, err
			}
			k++
		}
		if err = out.Set(str("length"), LivePrimitive(Number(k))); err != nil {
			return LiveValue{}, err
		}
		return result, nil
	}
	length, err := r.lengthOf(object.Object)
	if err != nil {
		return LiveValue{}, err
	}
	for k := float64(0); k < length; k++ {
		key := str(strconv.FormatFloat(k, 'f', 0, 64))
		value, err := object.Object.Get(key)
		if err != nil {
			return LiveValue{}, err
		}
		mapped, err := applyMap(value, k)
		if err != nil {
			return LiveValue{}, err
		}
		if err = out.Set(key, mapped); err != nil {
			return LiveValue{}, err
		}
	}
	if err = out.Set(str("length"), LivePrimitive(Number(length))); err != nil {
		return LiveValue{}, err
	}
	return result, nil
}

func (r *LiveCoreRealm) installArrayFrom() error {
	f, err := r.NativeFunction("from", 1, false, r.arrayFrom)
	if err != nil {
		return err
	}
	return r.define(r.Array, "from", LiveValue{Object: f})
}
