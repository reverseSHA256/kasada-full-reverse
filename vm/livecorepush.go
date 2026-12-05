package vm

import "strconv"

func (r *LiveCoreRealm) arrayPush(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	object, err := r.ToObject(receiver)
	if err != nil {
		return LiveValue{}, err
	}
	length, err := r.lengthOf(object.Object)
	if err != nil {
		return LiveValue{}, err
	}
	if length+float64(len(args)) > 9007199254740991 {
		return LiveValue{}, r.Coercion.typeError("push exceeds maximum array-like length")
	}
	for _, value := range args {
		key := LivePrimitive(String(strconv.FormatFloat(length, 'f', 0, 64)))
		if err = r.strictSet(object.Object, key, value); err != nil {
			return LiveValue{}, err
		}
		length++
	}
	if err = r.strictSet(object.Object, LivePrimitive(String("length")), LivePrimitive(Number(length))); err != nil {
		return LiveValue{}, err
	}
	return LivePrimitive(Number(length)), nil
}
