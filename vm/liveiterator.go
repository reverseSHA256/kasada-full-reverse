package vm

import "strconv"

// Ordinary array iteration rereads length. A Uint8 view uses its private length
// even when a user shadows the public getter. Completion releases the source.
type LiveArrayIterator struct {
	*LiveOrdinaryObject
	iterated LiveObject
	index    int
	// keys selects Array.prototype.keys semantics: the iterator yields the
	// index instead of the element, and never reads the element.
	keys bool
	// pairs selects Array.prototype.entries: each step yields [index, value].
	pairs bool
}

func (r *LiveCoreRealm) iteratorResult(value LiveValue, done bool) (LiveValue, error) {
	o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	for _, field := range []struct {
		name  string
		value LiveValue
	}{{"value", value}, {"done", LivePrimitive(Bool(done))}} {
		if _, err = o.DefineOwnProperty(LivePrimitive(String(field.name)), LiveProperty{Value: field.value, Writable: true, Enumerable: true, Configurable: true}); err != nil {
			return LiveValue{}, err
		}
	}
	return LiveValue{Object: o}, nil
}
func (r *LiveCoreRealm) arrayIteratorNext(this LiveValue, _ []LiveValue) (LiveValue, error) {
	it, ok := this.Object.(*LiveArrayIterator)
	if !ok {
		return LiveValue{}, r.Coercion.typeError("Array Iterator.next receiver lacks slots")
	}
	if it.iterated == nil {
		return r.iteratorResult(LivePrimitive(Undefined()), true)
	}
	length := 0.0
	if a, ok := it.iterated.(*LiveUint8Array); ok {
		length = float64(a.length)
	} else {
		var err error
		length, err = r.lengthOf(it.iterated)
		if err != nil {
			return LiveValue{}, err
		}
	}
	if float64(it.index) >= length {
		it.iterated = nil
		return r.iteratorResult(LivePrimitive(Undefined()), true)
	}
	index := it.index
	it.index++
	if it.keys {
		return r.iteratorResult(LivePrimitive(Number(float64(index))), false)
	}
	if it.pairs {
		v, err := it.iterated.Get(LivePrimitive(String(strconv.Itoa(index))))
		if err != nil {
			return LiveValue{}, err
		}
		pair, err := r.arrayValues([]LiveValue{LivePrimitive(Number(float64(index))), v})
		if err != nil {
			return LiveValue{}, err
		}
		return r.iteratorResult(pair, false)
	}
	v, err := it.iterated.Get(LivePrimitive(String(strconv.Itoa(index))))
	if err != nil {
		return LiveValue{}, err
	}
	return r.iteratorResult(v, false)
}
func (r *LiveCoreRealm) arrayValuesIterator(this LiveValue) (LiveValue, error) {
	value, err := r.ToObject(this)
	if err != nil {
		return LiveValue{}, err
	}
	o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ArrayIteratorPrototype}, r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	it := &LiveArrayIterator{LiveOrdinaryObject: o, iterated: value.Object}
	o.identity = it
	return LiveValue{Object: it}, nil
}
func (r *LiveCoreRealm) installArrayIterator() error {
	var err error
	r.IteratorPrototype, err = NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	r.ArrayIteratorPrototype, err = NewLiveOrdinaryObject(LiveValue{Object: r.IteratorPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	self, err := r.NativeFunction("[Symbol.iterator]", 0, false, func(this LiveValue, _ []LiveValue) (LiveValue, error) { return this, nil })
	if err != nil {
		return err
	}
	if _, err = r.IteratorPrototype.DefineOwnProperty(LiveIteratorKey(), LiveProperty{Value: LiveValue{Object: self}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	next, err := r.NativeFunction("next", 0, false, r.arrayIteratorNext)
	if err != nil {
		return err
	}
	if err = r.define(r.ArrayIteratorPrototype, "next", LiveValue{Object: next}); err != nil {
		return err
	}
	if _, err = r.ArrayIteratorPrototype.DefineOwnProperty(LiveToStringTagKey(), LiveProperty{Value: LivePrimitive(String("Array Iterator")), Configurable: true}); err != nil {
		return err
	}
	values, err := r.NativeFunction("values", 0, false, func(this LiveValue, _ []LiveValue) (LiveValue, error) { return r.arrayValuesIterator(this) })
	if err != nil {
		return err
	}
	if err = r.define(r.ArrayPrototype, "values", LiveValue{Object: values}); err != nil {
		return err
	}
	if _, err = r.ArrayPrototype.DefineOwnProperty(LiveIteratorKey(), LiveProperty{Value: LiveValue{Object: values}, Writable: true, Configurable: true}); err != nil {
		return err
	}
	typedValues, err := r.NativeFunction("values", 0, false, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
		if _, ok := this.Object.(*LiveUint8Array); !ok {
			return LiveValue{}, r.Coercion.typeError("typed values receiver lacks slots")
		}
		return r.arrayValuesIterator(this)
	})
	if err != nil {
		return err
	}
	if err = r.define(r.TypedArrayPrototype, "values", LiveValue{Object: typedValues}); err != nil {
		return err
	}
	_, err = r.TypedArrayPrototype.DefineOwnProperty(LiveIteratorKey(), LiveProperty{Value: LiveValue{Object: typedValues}, Writable: true, Configurable: true})
	return err
}
