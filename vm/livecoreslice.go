package vm

import (
	"fmt"
	"math"
	"strconv"
)

func (r *LiveCoreRealm) lengthOf(object LiveObject) (float64, error) {
	v, err := object.Get(LivePrimitive(String("length")))
	if err != nil {
		return 0, err
	}
	n, err := r.Coercion.ToNumber(v)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(n) || n <= 0 {
		return 0, nil
	}
	return math.Min(math.Trunc(n), 9007199254740991), nil
}
func (r *LiveCoreRealm) relativeIndex(value LiveValue, length float64) (float64, error) {
	n, err := r.Coercion.ToNumber(value)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(n) {
		n = 0
	}
	n = math.Trunc(n)
	if n < 0 {
		return math.Max(length+n, 0), nil
	}
	return math.Min(n, length), nil
}
func (r *LiveCoreRealm) arraySpeciesCreate(original LiveValue, count float64) (LiveValue, error) {
	constructor := LivePrimitive(Undefined())
	if _, array := original.Object.(*LiveArray); array {
		var err error
		constructor, err = original.Object.Get(LivePrimitive(String("constructor")))
		if err != nil {
			return LiveValue{}, err
		}
		if constructor.Object != nil {
			constructor, err = constructor.Object.Get(LiveSpeciesKey())
			if err != nil {
				return LiveValue{}, err
			}
			if liveNullish(constructor) {
				constructor = LivePrimitive(Undefined())
			}
		}
	}
	if !liveDefined(constructor) {
		return r.newArray([]LiveValue{LivePrimitive(Number(count))})
	}
	if !liveIsConstructor(constructor) {
		return LiveValue{}, r.Coercion.typeError("array species is not a constructor")
	}
	return constructor.Object.(LiveConstructable).Construct([]LiveValue{LivePrimitive(Number(count))})
}
func (r *LiveCoreRealm) strictSet(object LiveObject, key, value LiveValue) error {
	setter, ok := object.(LiveReceiverSetter)
	if !ok {
		return fmt.Errorf("native strict assignment requires receiver-preserving Set host")
	}
	success, err := setter.SetWithReceiver(key, value, LiveValue{Object: object})
	if err != nil {
		return err
	}
	if !success {
		return r.Coercion.typeError("native property assignment rejected")
	}
	return nil
}
func (r *LiveCoreRealm) createDataProperty(object LiveObject, key, value LiveValue) error {
	property := LiveProperty{Value: value, Writable: true, Enumerable: true, Configurable: true}
	var success bool
	var err error
	if partial, ok := object.(LivePartialPropertyObject); ok {
		success, err = partial.DefinePropertyDescriptor(key, LivePropertyUpdate{Property: property, HasValue: true, HasWritable: true, HasEnumerable: true, HasConfigurable: true})
	} else if own, ok := object.(LiveOwnPropertyObject); ok {
		success, err = own.DefineOwnProperty(key, property)
	} else {
		return fmt.Errorf("native data property creation requires descriptor host")
	}
	if err != nil {
		return err
	}
	if !success {
		return r.Coercion.typeError("native data property definition rejected")
	}
	return nil
}

func (r *LiveCoreRealm) arraySlice(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if receiver.Object == nil {
		if liveNullish(receiver) {
			return LiveValue{}, r.Coercion.typeError("slice receiver is nullish")
		}
		return LiveValue{}, fmt.Errorf("slice primitive receiver boxing is not installed")
	}
	length, err := r.lengthOf(receiver.Object)
	if err != nil {
		return LiveValue{}, err
	}
	start, err := r.relativeIndex(liveArgument(args, 0), length)
	if err != nil {
		return LiveValue{}, err
	}
	end := length
	if value := liveArgument(args, 1); liveDefined(value) {
		end, err = r.relativeIndex(value, length)
		if err != nil {
			return LiveValue{}, err
		}
	}
	count := math.Max(end-start, 0)
	result, err := r.arraySpeciesCreate(receiver, count)
	if err != nil {
		return LiveValue{}, err
	}
	if result.Object == nil {
		return LiveValue{}, fmt.Errorf("array species returned non-object construct result")
	}
	if count > float64(liveArgumentLimit(r.ArgumentLimit)) {
		return LiveValue{}, fmt.Errorf("slice exceeds configured iteration limit")
	}
	for n := 0.; n < count; n++ {
		key := LivePrimitive(String(strconv.FormatFloat(start+n, 'f', 0, 64)))
		present, err := receiver.Object.Has(key)
		if err != nil {
			return LiveValue{}, err
		}
		if present {
			value, err := receiver.Object.Get(key)
			if err != nil {
				return LiveValue{}, err
			}
			if err = r.createDataProperty(result.Object, LivePrimitive(String(strconv.FormatFloat(n, 'f', 0, 64))), value); err != nil {
				return LiveValue{}, err
			}
		}
	}
	if err = r.strictSet(result.Object, LivePrimitive(String("length")), LivePrimitive(Number(count))); err != nil {
		return LiveValue{}, err
	}
	return result, nil
}

func (r *LiveCoreRealm) installSlice() error {
	species, err := r.NativeFunction("get [Symbol.species]", 0, false, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) { return receiver, nil })
	if err != nil {
		return err
	}
	success, err := r.Array.DefineOwnProperty(LiveSpeciesKey(), LiveProperty{Accessor: true, Getter: LiveValue{Object: species}, Configurable: true})
	if err != nil {
		return err
	}
	if !success {
		return fmt.Errorf("initial Array species rejected")
	}
	slice, err := r.NativeFunction("slice", 2, false, r.arraySlice)
	if err != nil {
		return err
	}
	return r.define(r.ArrayPrototype, "slice", LiveValue{Object: slice})
}
