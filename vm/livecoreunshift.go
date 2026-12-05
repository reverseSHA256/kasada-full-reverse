package vm

import (
	"fmt"
	"strconv"
)

func (r *LiveCoreRealm) arrayUnshift(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	object, err := r.ToObject(receiver)
	if err != nil {
		return LiveValue{}, err
	}
	length, err := r.lengthOf(object.Object)
	if err != nil {
		return LiveValue{}, err
	}
	count := float64(len(args))
	if length+count > 9007199254740991 {
		return LiveValue{}, r.Coercion.typeError("unshift exceeds maximum array-like length")
	}
	if count > 0 {
		if length+count > float64(liveArgumentLimit(r.ArgumentLimit)) {
			return LiveValue{}, fmt.Errorf("unshift exceeds configured element limit")
		}
		for k := int(length); k > 0; k-- {
			from, to := LivePrimitive(String(strconv.Itoa(k-1))), LivePrimitive(String(strconv.Itoa(k+len(args)-1)))
			exists, err := object.Object.Has(from)
			if err != nil {
				return LiveValue{}, err
			}
			if exists {
				value, err := object.Object.Get(from)
				if err != nil {
					return LiveValue{}, err
				}
				if err = r.strictSet(object.Object, to, value); err != nil {
					return LiveValue{}, err
				}
			} else if err = r.strictDelete(object.Object, to); err != nil {
				return LiveValue{}, err
			}
		}
		for i, value := range args {
			if err = r.strictSet(object.Object, LivePrimitive(String(strconv.Itoa(i))), value); err != nil {
				return LiveValue{}, err
			}
		}
	}
	if err = r.strictSet(object.Object, LivePrimitive(String("length")), LivePrimitive(Number(length+count))); err != nil {
		return LiveValue{}, err
	}
	return LivePrimitive(Number(length + count)), nil
}
func (r *LiveCoreRealm) installUnshift() error {
	unshift, err := r.NativeFunction("unshift", 1, false, r.arrayUnshift)
	if err != nil {
		return err
	}
	return r.define(r.ArrayPrototype, "unshift", LiveValue{Object: unshift})
}
