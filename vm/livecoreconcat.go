package vm

import (
	"fmt"
	"strconv"
)

func (r *LiveCoreRealm) arrayConcat(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if receiver.Object == nil {
		if liveNullish(receiver) {
			return LiveValue{}, r.Coercion.typeError("concat receiver is nullish")
		}
		return LiveValue{}, fmt.Errorf("concat primitive receiver boxing is not installed")
	}
	result, err := r.arraySpeciesCreate(receiver, 0)
	if err != nil {
		return LiveValue{}, err
	}
	if result.Object == nil {
		return LiveValue{}, fmt.Errorf("array species did not construct an object")
	}
	items := append([]LiveValue{receiver}, args...)
	n := 0.
	index := func(n float64) LiveValue { return LivePrimitive(String(strconv.FormatFloat(n, 'f', 0, 64))) }
	for _, item := range items {
		spread := false
		if item.Object != nil {
			flag, err := item.Object.Get(LiveConcatSpreadableKey())
			if err != nil {
				return LiveValue{}, err
			}
			if liveDefined(flag) {
				spread = liveTruthy(flag)
			} else {
				_, spread = item.Object.(*LiveArray)
			}
		}
		if spread {
			length, err := r.lengthOf(item.Object)
			if err != nil {
				return LiveValue{}, err
			}
			if n+length > 9007199254740991 {
				return LiveValue{}, r.Coercion.typeError("concat length exceeds maximum safe integer")
			}
			if n+length > float64(liveArgumentLimit(r.ArgumentLimit)) {
				return LiveValue{}, fmt.Errorf("concat exceeds configured iteration limit")
			}
			for k := 0.; k < length; k++ {
				present, err := item.Object.Has(index(k))
				if err != nil {
					return LiveValue{}, err
				}
				if present {
					value, err := item.Object.Get(index(k))
					if err != nil {
						return LiveValue{}, err
					}
					if err = r.createDataProperty(result.Object, index(n), value); err != nil {
						return LiveValue{}, err
					}
				}
				n++
			}
		} else {
			if n >= 9007199254740991 {
				return LiveValue{}, r.Coercion.typeError("concat length exceeds maximum safe integer")
			}
			if err = r.createDataProperty(result.Object, index(n), item); err != nil {
				return LiveValue{}, err
			}
			n++
		}
	}
	if err = r.strictSet(result.Object, LivePrimitive(String("length")), LivePrimitive(Number(n))); err != nil {
		return LiveValue{}, err
	}
	return result, nil
}
