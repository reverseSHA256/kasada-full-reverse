package vm

import "strconv"

// Array.prototype.forEach: ToObject, LengthOfArrayLike, callable check, then
// HasProperty/Get/Call per index. Observed identically in Node, goja and Frida
// QJS (evidence/2026-10-17/foreach/original/).
func (r *LiveCoreRealm) arrayForEach(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	object, err := r.ToObject(receiver)
	if err != nil {
		return LiveValue{}, err
	}
	length, err := r.lengthOf(object.Object)
	if err != nil {
		return LiveValue{}, err
	}
	callback := liveArgument(args, 0)
	if !liveIsCallable(callback) {
		return LiveValue{}, r.Coercion.typeError("forEach callback is not a function")
	}
	thisArg := liveArgument(args, 1)
	for k := float64(0); k < length; k++ {
		key := LivePrimitive(String(strconv.FormatFloat(k, 'f', 0, 64)))
		present, err := object.Object.Has(key)
		if err != nil {
			return LiveValue{}, err
		}
		if !present {
			continue
		}
		value, err := object.Object.Get(key)
		if err != nil {
			return LiveValue{}, err
		}
		if _, err = liveInvoke(callback, thisArg, []LiveValue{value, LivePrimitive(Number(k)), object}); err != nil {
			return LiveValue{}, err
		}
	}
	return LivePrimitive(Undefined()), nil
}

func (r *LiveCoreRealm) installForEach() error {
	f, err := r.NativeFunction("forEach", 1, false, r.arrayForEach)
	if err != nil {
		return err
	}
	return r.define(r.ArrayPrototype, "forEach", LiveValue{Object: f})
}

// Array.prototype.map: like forEach, but writes each callback result into an
// ArraySpeciesCreate(O, len) result at the same index; holes stay holes.
// Observed in Node, goja and Frida QJS (evidence/2026-10-17/arraymap/original/).
func (r *LiveCoreRealm) arrayMap(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	object, err := r.ToObject(receiver)
	if err != nil {
		return LiveValue{}, err
	}
	length, err := r.lengthOf(object.Object)
	if err != nil {
		return LiveValue{}, err
	}
	callback := liveArgument(args, 0)
	if !liveIsCallable(callback) {
		return LiveValue{}, r.Coercion.typeError("map callback is not a function")
	}
	thisArg := liveArgument(args, 1)
	result, err := r.arraySpeciesCreate(object, length)
	if err != nil {
		return LiveValue{}, err
	}
	for k := float64(0); k < length; k++ {
		key := LivePrimitive(String(strconv.FormatFloat(k, 'f', 0, 64)))
		present, err := object.Object.Has(key)
		if err != nil {
			return LiveValue{}, err
		}
		if !present {
			continue
		}
		value, err := object.Object.Get(key)
		if err != nil {
			return LiveValue{}, err
		}
		mapped, err := liveInvoke(callback, thisArg, []LiveValue{value, LivePrimitive(Number(k)), object})
		if err != nil {
			return LiveValue{}, err
		}
		owner, ok := result.Object.(LiveOwnPropertyObject)
		if !ok {
			return LiveValue{}, r.Coercion.typeError("map result lacks property storage")
		}
		if ok, err := owner.DefineOwnProperty(key, LiveProperty{Value: mapped, Writable: true, Enumerable: true, Configurable: true}); err != nil {
			return LiveValue{}, err
		} else if !ok {
			return LiveValue{}, r.Coercion.typeError("Cannot add property " + key.Primitive.Str)
		}
	}
	return result, nil
}

func (r *LiveCoreRealm) installMap() error {
	f, err := r.NativeFunction("map", 1, false, r.arrayMap)
	if err != nil {
		return err
	}
	return r.define(r.ArrayPrototype, "map", LiveValue{Object: f})
}
