package vm

import (
	"fmt"
	"strconv"
)

func (r *LiveCoreRealm) arrayJoin(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	object, err := r.ToObject(receiver)
	if err != nil {
		return LiveValue{}, err
	}
	length, err := r.lengthOf(object.Object)
	if err != nil {
		return LiveValue{}, err
	}
	separator := ","
	if v := liveArgument(args, 0); liveDefined(v) {
		separator, err = r.Coercion.ToString(v)
		if err != nil {
			return LiveValue{}, err
		}
	}
	if length > float64(liveArgumentLimit(r.ArgumentLimit)) {
		return LiveValue{}, fmt.Errorf("Array.join exceeds configured element limit")
	}
	if a, ok := object.Object.(*LiveArray); ok {
		if r.joining == nil {
			r.joining = map[*LiveArray]bool{}
		}
		if r.joining[a] {
			return LivePrimitive(String("")), nil
		}
		r.joining[a] = true
		defer delete(r.joining, a)
	}
	out := []uint16{}
	sep := UTF16Units(separator)
	for i := 0; i < int(length); i++ {
		if i > 0 {
			out = append(out, sep...)
		}
		v, err := object.Object.Get(LivePrimitive(String(strconv.Itoa(i))))
		if err != nil {
			return LiveValue{}, err
		}
		if !liveNullish(v) {
			s, err := r.Coercion.ToString(v)
			if err != nil {
				return LiveValue{}, err
			}
			out = append(out, UTF16Units(s)...)
		}
	}
	return LivePrimitive(String(UTF16String(out))), nil
}

func (r *LiveCoreRealm) installJoin() error {
	join, err := r.NativeFunction("join", 1, false, r.arrayJoin)
	if err != nil {
		return err
	}
	if err = r.define(r.ArrayPrototype, "join", LiveValue{Object: join}); err != nil {
		return err
	}
	toString, err := r.NativeFunction("toString", 0, false, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
		object, err := r.ToObject(receiver)
		if err != nil {
			return LiveValue{}, err
		}
		join, err := object.Object.Get(LivePrimitive(String("join")))
		if err != nil {
			return LiveValue{}, err
		}
		if liveIsCallable(join) {
			return liveInvoke(join, object, nil)
		}
		return r.objectToString(object, nil)
	})
	if err != nil {
		return err
	}
	return r.define(r.ArrayPrototype, "toString", LiveValue{Object: toString})
}
