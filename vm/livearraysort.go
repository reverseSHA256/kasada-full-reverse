package vm

import (
	"strconv"
	"unicode/utf16"
)

// Array.prototype.sort and Array.of, ES2026 23.1.3.30 and 23.1.2.3.
//
// Both were located from the live j-1.2.917 program's own trace rather than
// guessed: an undefined callee is probed for the VM closure marker by handler
// op 31, which throws V8's nullish-access TypeError, and the member chains
// recorded beside those throws end in "Array of" and "Object keys sort". The
// second one aborts the permission collector's generator, which is why that run
// derived no key material and posted no /tl body.
//
// Behaviour and error wording are the ORIGINAL engines' over a fixed case
// matrix (vm/testdata/livearraysort-original.json); Node is the baseline.
// Four goja differences are recorded there whole, including goja's "-0,0" for
// SortCompare over negative zero.
//
// The sort is a binary insertion sort. That is not a performance choice: V8
// (like Java and CPython) runs TimSort, and TimSort sorts any run shorter than
// 64 elements with exactly this algorithm, so for those lengths the comparator
// call ORDER and COUNT match V8's, not merely the result. The two-element
// `sort-tostring-order` case pins that down: V8 converts the second element
// first, which is what a binary search of a[0..1) with a[1] in hand does. At 64
// elements and above the result is still identical and still stable, but the
// comparator call sequence is this algorithm's rather than TimSort's merges;
// that is a stated boundary, not a measured equivalence.

// liveSortCompare is SortCompare, ES2026 23.1.3.30.1: undefined sorts last
// whatever the comparator says, a comparator result is coerced with ToNumber
// and NaN becomes +0, and the default comparison is over UTF-16 code units.
func (r *LiveCoreRealm) liveSortCompare(x, y, comparator LiveValue) (float64, error) {
	xUndefined, yUndefined := !liveDefined(x), !liveDefined(y)
	switch {
	case xUndefined && yUndefined:
		return 0, nil
	case xUndefined:
		return 1, nil
	case yUndefined:
		return -1, nil
	}
	if liveDefined(comparator) {
		result, err := liveInvoke(comparator, LivePrimitive(Undefined()), []LiveValue{x, y})
		if err != nil {
			return 0, err
		}
		v, err := r.Coercion.ToNumber(result)
		if err != nil {
			return 0, err
		}
		if v != v {
			return 0, nil
		}
		return v, nil
	}
	xString, err := r.Coercion.ToString(x)
	if err != nil {
		return 0, err
	}
	yString, err := r.Coercion.ToString(y)
	if err != nil {
		return 0, err
	}
	// Code-unit order. Go's string comparison is over UTF-8 bytes, which
	// disagrees with UTF-16 order above the BMP, so compare the units.
	a, b := utf16.Encode([]rune(xString)), utf16.Encode([]rune(yString))
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1, nil
			}
			return 1, nil
		}
	}
	switch {
	case len(a) < len(b):
		return -1, nil
	case len(a) > len(b):
		return 1, nil
	}
	return 0, nil
}

// liveBinaryInsertionSort is stable: an element is inserted AFTER every element
// the comparator calls equal, so the search keeps moving right on a zero.
func (r *LiveCoreRealm) liveBinaryInsertionSort(items []LiveValue, comparator LiveValue) error {
	for i := 1; i < len(items); i++ {
		element := items[i]
		low, high := 0, i
		for low < high {
			mid := int(uint(low+high) >> 1)
			order, err := r.liveSortCompare(element, items[mid], comparator)
			if err != nil {
				return err
			}
			if order < 0 {
				high = mid
			} else {
				low = mid + 1
			}
		}
		copy(items[low+1:i+1], items[low:i])
		items[low] = element
	}
	return nil
}

func (r *LiveCoreRealm) arraySort(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	comparator := liveArgument(args, 0)
	if liveDefined(comparator) && !liveIsCallable(comparator) {
		// Node 24/V8 appends the offending value to this message; measured for
		// a number and for null. An object comparator is not in the matrix, so
		// its rendering here is this realm's ToString, not a measured value.
		text, err := r.Coercion.ToString(comparator)
		if err != nil {
			return LiveValue{}, err
		}
		return LiveValue{}, r.Coercion.typeError(
			"The comparison function must be either a function or undefined: " + text)
	}
	// ToObject first: a nullish receiver throws V8's conversion message here,
	// not the "called on null or undefined" wording the other methods use.
	object, err := r.ToObject(receiver)
	if err != nil {
		return LiveValue{}, err
	}
	length, err := r.lengthOf(object.Object)
	if err != nil {
		return LiveValue{}, err
	}
	// SortIndexedProperties with holes skipped: absent indices are not
	// collected, so they end up beyond the written items and are deleted.
	items := []LiveValue{}
	for index := 0; index < int(length); index++ {
		value, present, err := r.arrayElement(object, index)
		if err != nil {
			return LiveValue{}, err
		}
		if present {
			items = append(items, value)
		}
	}
	if err = r.liveBinaryInsertionSort(items, comparator); err != nil {
		return LiveValue{}, err
	}
	// The write-back is Set(..., throw), so a non-writable index rejects rather
	// than being silently dropped: Array.prototype.sort.call("ba") throws in
	// V8 because a String box's indices are immutable data properties.
	for index, value := range items {
		key := LivePrimitive(String(strconv.Itoa(index)))
		if err = r.liveSortWrite(object, key, value); err != nil {
			return LiveValue{}, err
		}
	}
	if deleter, ok := object.Object.(interface {
		Delete(LiveValue) (bool, error)
	}); ok {
		for index := len(items); index < int(length); index++ {
			if _, err = deleter.Delete(LivePrimitive(String(strconv.Itoa(index)))); err != nil {
				return LiveValue{}, err
			}
		}
	}
	return object, nil
}

// arrayOf is Array.of: the argument count is handed to a constructible `this`,
// so Array.of.call(C, "a", "b") constructs C(2) and then fills it.
// liveSortWrite is Set(O, key, value, true): a refused write throws V8's
// read-only message, which names the receiver through Object.prototype.toString.
func (r *LiveCoreRealm) liveSortWrite(object, key, value LiveValue) error {
	setter, ok := object.Object.(LiveReceiverSetter)
	if !ok {
		return object.Object.Set(key, value)
	}
	written, err := setter.SetWithReceiver(key, value, object)
	if err != nil {
		return err
	}
	if written {
		return nil
	}
	tag, err := r.objectToString(object, nil)
	if err != nil {
		return err
	}
	name, err := r.Coercion.ToString(key)
	if err != nil {
		return err
	}
	return r.Coercion.typeError("Cannot assign to read only property '" + name +
		"' of object '" + tag.Primitive.Str + "'")
}

func (r *LiveCoreRealm) arrayOf(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	length := float64(len(args))
	var result LiveValue
	var err error
	if constructable, ok := receiver.Object.(LiveConstructable); ok && liveIsConstructor(receiver) {
		result, err = constructable.Construct([]LiveValue{LivePrimitive(Number(length))})
	} else {
		result, err = r.newArray(nil)
	}
	if err != nil {
		return LiveValue{}, err
	}
	if result.Object == nil {
		return LiveValue{}, r.Coercion.typeError("Array.of requires an object result")
	}
	for index, value := range args {
		if err = result.Object.Set(LivePrimitive(String(strconv.Itoa(index))), value); err != nil {
			return LiveValue{}, err
		}
	}
	if err = result.Object.Set(LivePrimitive(String("length")), LivePrimitive(Number(length))); err != nil {
		return LiveValue{}, err
	}
	return result, nil
}

func (r *LiveCoreRealm) installArraySort() error {
	sort, err := r.NativeFunction("sort", 1, false, r.arraySort)
	if err != nil {
		return err
	}
	if err = r.define(r.ArrayPrototype, "sort", LiveValue{Object: sort}); err != nil {
		return err
	}
	of, err := r.NativeFunction("of", 0, false, r.arrayOf)
	if err != nil {
		return err
	}
	return r.define(r.Array, "of", LiveValue{Object: of})
}
