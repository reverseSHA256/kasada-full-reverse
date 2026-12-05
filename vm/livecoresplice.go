package vm

import (
	"fmt"
	"math"
	"strconv"
)

func (r *LiveCoreRealm) strictDelete(object LiveObject, key LiveValue) error {
	deletable, ok := object.(LiveDeletable)
	if !ok {
		return fmt.Errorf("native deletion requires Delete host")
	}
	success, err := deletable.Delete(key)
	if err != nil {
		return err
	}
	if !success {
		return r.Coercion.typeError("native property deletion rejected")
	}
	return nil
}
func (r *LiveCoreRealm) arraySplice(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if receiver.Object == nil {
		if liveNullish(receiver) {
			return LiveValue{}, r.Coercion.typeError("splice receiver is nullish")
		}
		return LiveValue{}, fmt.Errorf("splice primitive receiver boxing is not installed")
	}
	length, err := r.lengthOf(receiver.Object)
	if err != nil {
		return LiveValue{}, err
	}
	start, err := r.relativeIndex(liveArgument(args, 0), length)
	if err != nil {
		return LiveValue{}, err
	}
	remove, insert := 0., 0.
	if len(args) == 1 {
		remove = length - start
	} else if len(args) > 1 {
		insert = float64(len(args) - 2)
		n, err := r.Coercion.ToNumber(args[1])
		if err != nil {
			return LiveValue{}, err
		}
		if math.IsNaN(n) {
			n = 0
		}
		remove = math.Min(math.Max(math.Trunc(n), 0), length-start)
	}
	newLength := length + insert - remove
	if newLength > 9007199254740991 {
		return LiveValue{}, r.Coercion.typeError("splice length exceeds maximum safe integer")
	}
	result, err := r.arraySpeciesCreate(receiver, remove)
	if err != nil {
		return LiveValue{}, err
	}
	if result.Object == nil {
		return LiveValue{}, fmt.Errorf("array species did not construct an object")
	}
	if length > float64(liveArgumentLimit(r.ArgumentLimit)) {
		return LiveValue{}, fmt.Errorf("splice exceeds configured iteration limit")
	}
	index := func(n float64) LiveValue { return LivePrimitive(String(strconv.FormatFloat(n, 'f', 0, 64))) }
	for k := 0.; k < remove; k++ {
		key := index(start + k)
		present, err := receiver.Object.Has(key)
		if err != nil {
			return LiveValue{}, err
		}
		if present {
			value, err := receiver.Object.Get(key)
			if err != nil {
				return LiveValue{}, err
			}
			if err = r.createDataProperty(result.Object, index(k), value); err != nil {
				return LiveValue{}, err
			}
		}
	}
	if err = r.strictSet(result.Object, LivePrimitive(String("length")), LivePrimitive(Number(remove))); err != nil {
		return LiveValue{}, err
	}
	move := func(from, to float64) error {
		present, err := receiver.Object.Has(index(from))
		if err != nil {
			return err
		}
		if !present {
			return r.strictDelete(receiver.Object, index(to))
		}
		value, err := receiver.Object.Get(index(from))
		if err != nil {
			return err
		}
		return r.strictSet(receiver.Object, index(to), value)
	}
	if insert < remove {
		for k := start; k < length-remove; k++ {
			if err = move(k+remove, k+insert); err != nil {
				return LiveValue{}, err
			}
		}
		for k := length; k > newLength; k-- {
			if err = r.strictDelete(receiver.Object, index(k-1)); err != nil {
				return LiveValue{}, err
			}
		}
	} else if insert > remove {
		for k := length - remove; k > start; k-- {
			if err = move(k+remove-1, k+insert-1); err != nil {
				return LiveValue{}, err
			}
		}
	}
	for i := 2; i < len(args); i++ {
		if err = r.strictSet(receiver.Object, index(start+float64(i-2)), args[i]); err != nil {
			return LiveValue{}, err
		}
	}
	if err = r.strictSet(receiver.Object, LivePrimitive(String("length")), LivePrimitive(Number(newLength))); err != nil {
		return LiveValue{}, err
	}
	return result, nil
}
