package vm

import (
	"sort"
	"strconv"
)

// LiveArray adds the observed array-index/length descriptor behavior to the
// ordinary property host. Methods such as push are supplied by its prototype;
// this type does not silently replace mutable realm methods with Go shortcuts.
type LiveArray struct {
	*LiveOrdinaryObject
	// This selects only the recorded goja/QJS readonly-length assignment path.
	// The default follows Node's observed omission of those conversions. It is
	// an explicit runtime choice, not an assertion that engines are equivalent.
	CoerceReadOnlyLength bool
}

func NewLiveArray(prototype LiveValue, coercion LiveCoercion, length uint32) (*LiveArray, error) {
	object, err := NewLiveOrdinaryObject(prototype, coercion)
	if err != nil {
		return nil, err
	}
	array := &LiveArray{LiveOrdinaryObject: object}
	object.identity, object.dense = array, true
	_, err = object.DefineOwnProperty(LivePrimitive(String("length")), LiveProperty{Value: LivePrimitive(Number(float64(length))), Writable: true})
	if err != nil {
		return nil, err
	}
	return array, nil
}

// LiveArrayIndexWriteHook, when set (research only), observes every indexed
// element definition, so a serialized array's elements can be traced back to
// the step that wrote them.
var LiveArrayIndexWriteHook func(array *LiveArray, index uint64, value LiveValue)

func (a *LiveArray) Set(key, value LiveValue) error {
	// a[i] = v on an element of the dense run: skips number -> key string ->
	// index parse (LiveOrdinaryObject.Get does the same for reads).
	if o := a.LiveOrdinaryObject; o.dense && key.Object == nil && key.Symbol == nil && key.Primitive.Kind == KindNumber {
		n := key.Primitive.Num
		if i := int(n); i >= 0 && i < len(o.elems) && float64(i) == n {
			o.elems[i] = value
			if LiveArrayIndexWriteHook != nil {
				LiveArrayIndexWriteHook(a, uint64(i), value)
			}
			return nil
		}
	}
	key, err := a.Coercion.ToPropertyKey(key)
	if err != nil {
		return err
	}
	if a.CoerceReadOnlyLength && key.Symbol == nil && key.Primitive.Str == "length" {
		d, exists, err := a.OwnProperty(key)
		if err != nil {
			return err
		}
		if exists && !d.Writable {
			d.Value = value
			_, err = a.DefineOwnProperty(key, d)
			return err
		}
	}
	_, err = a.LiveOrdinaryObject.SetWithReceiver(key, value, LiveValue{Object: a})
	return err
}

func (a *LiveArray) DefineOwnProperty(key LiveValue, property LiveProperty) (bool, error) {
	k, err := liveCanonicalKey(key)
	if err != nil {
		return false, err
	}
	if k.symbol == nil && k.text == "length" {
		return a.defineLength(property)
	}
	if k.symbol == nil {
		if index, ok := liveArrayIndex(k.text); ok {
			lengthKey := LivePrimitive(String("length"))
			length, _, err := a.OwnProperty(lengthKey)
			if err != nil {
				return false, err
			}
			old := uint64(length.Value.Primitive.Num)
			if index >= old && !length.Writable {
				return false, nil
			}
			success, err := a.LiveOrdinaryObject.DefineOwnProperty(key, property)
			if err != nil || !success {
				return success, err
			}
			if LiveArrayIndexWriteHook != nil {
				LiveArrayIndexWriteHook(a, index, property.Value)
			}
			if index >= old {
				length.Value = LivePrimitive(Number(float64(index + 1)))
				return a.LiveOrdinaryObject.DefineOwnProperty(lengthKey, length)
			}
			return true, nil
		}
	}
	return a.LiveOrdinaryObject.DefineOwnProperty(key, property)
}

func (a *LiveArray) defineLength(property LiveProperty) (bool, error) {
	key := LivePrimitive(String("length"))
	if property.Accessor {
		return a.LiveOrdinaryObject.DefineOwnProperty(key, property)
	}
	// The original conversion is observable twice, not a reused numeric value.
	first, err := a.Coercion.ToNumber(property.Value)
	if err != nil {
		return false, err
	}
	newLength := toUint32(first)
	number, err := a.Coercion.ToNumber(property.Value)
	if err != nil {
		return false, err
	}
	if float64(newLength) != number {
		return false, a.Coercion.rangeError("invalid array length")
	}
	property.Value = LivePrimitive(Number(float64(newLength)))
	// Conversions can grow/freeze the array; read its current descriptor after
	// both calls, as observed with the original length-mutating callbacks.
	old, _, err := a.OwnProperty(key)
	if err != nil {
		return false, err
	}
	oldLength := uint32(old.Value.Primitive.Num)
	if newLength >= oldLength {
		return a.LiveOrdinaryObject.DefineOwnProperty(key, property)
	}
	if !old.Writable {
		return false, nil
	}
	freeze := !property.Writable
	property.Writable = true
	success, err := a.LiveOrdinaryObject.DefineOwnProperty(key, property)
	if err != nil || !success {
		return success, err
	}
	// Dense elements are all configurable, so deleting them from the top down
	// always succeeds: that is a truncation.
	if uint32(len(a.elems)) > newLength {
		clear(a.elems[newLength:])
		a.elems = a.elems[:newLength]
	}
	indices := []uint64{}
	for _, slot := range a.slots {
		if slot.flags&liveSlotDead != 0 {
			continue
		}
		key := slot.key
		if key.symbol == nil {
			if index, ok := liveArrayIndex(key.text); ok && index >= uint64(newLength) {
				indices = append(indices, index)
			}
		}
	}
	sort.Slice(indices, func(i, j int) bool { return indices[i] > indices[j] })
	for _, index := range indices {
		success, err = a.Delete(LivePrimitive(String(strconv.FormatUint(index, 10))))
		if err != nil {
			return false, err
		}
		if !success {
			property.Value = LivePrimitive(Number(float64(index + 1)))
			property.Writable = !freeze
			_, err = a.LiveOrdinaryObject.DefineOwnProperty(key, property)
			return false, err
		}
	}
	if freeze {
		property.Writable = false
		return a.LiveOrdinaryObject.DefineOwnProperty(key, property)
	}
	return true, nil
}
