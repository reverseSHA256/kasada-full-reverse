package vm

import (
	"math"
	"strconv"
)

// Array.prototype methods the 904 program reaches. Behaviour and error wording
// were recorded by running the ORIGINAL engines over a fixed case matrix
// (vm/testdata/livearrayextra-original.json); Node is the baseline.
//
// indexOf/lastIndexOf use strict equality and skip absent indices, includes
// uses SameValueZero and does not skip them, and the iterating methods visit
// only present indices. Every receiver goes through ToObject so array-likes
// work, and a nullish receiver throws V8's named message.

func (r *LiveCoreRealm) arrayReceiver(method string, receiver LiveValue) (LiveValue, float64, error) {
	if liveNullish(receiver) {
		return LiveValue{}, 0, r.Coercion.typeError("Array.prototype." + method + " called on null or undefined")
	}
	object, err := r.ToObject(receiver)
	if err != nil {
		return LiveValue{}, 0, err
	}
	length, err := r.lengthOf(object.Object)
	if err != nil {
		return LiveValue{}, 0, err
	}
	return object, length, nil
}

func (r *LiveCoreRealm) arrayElement(object LiveValue, index int) (LiveValue, bool, error) {
	key := LivePrimitive(String(strconv.Itoa(index)))
	present, err := object.Object.Has(key)
	if err != nil || !present {
		return LiveValue{}, false, err
	}
	value, err := object.Object.Get(key)
	return value, true, err
}

// arrayRelativeIndex applies the fromIndex rules: fractional values truncate,
// a negative value counts from the end and clamps at zero.
func (r *LiveCoreRealm) arrayRelativeIndex(value LiveValue, length float64) (float64, error) {
	n, err := r.toIntegerOrInfinity(value)
	if err != nil {
		return 0, err
	}
	if n < 0 {
		n += length
		if n < 0 {
			n = 0
		}
	}
	return n, nil
}

func (r *LiveCoreRealm) installArrayExtras() error {
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	type method struct {
		name   string
		length float64
		body   func(LiveValue, []LiveValue) (LiveValue, error)
	}
	search := func(name string, last bool) func(LiveValue, []LiveValue) (LiveValue, error) {
		return func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
			object, length, err := r.arrayReceiver(name, receiver)
			if err != nil {
				return LiveValue{}, err
			}
			target := liveArgument(args, 0)
			if length == 0 {
				return num(-1), nil
			}
			start := 0.0
			if last {
				start = length - 1
				if len(args) > 1 {
					n, err := r.toIntegerOrInfinity(args[1])
					if err != nil {
						return LiveValue{}, err
					}
					if n < 0 {
						n += length
					}
					if n < 0 {
						return num(-1), nil
					}
					start = math.Min(n, length-1)
				}
			} else if len(args) > 1 {
				n, err := r.arrayRelativeIndex(args[1], length)
				if err != nil {
					return LiveValue{}, err
				}
				if n >= length {
					return num(-1), nil
				}
				start = n
			}
			step := 1
			if last {
				step = -1
			}
			for index := int(start); index >= 0 && float64(index) < length; index += step {
				element, present, err := r.arrayElement(object, index)
				if err != nil {
					return LiveValue{}, err
				}
				if !present {
					continue
				}
				equal, err := r.Coercion.Binary("===", element, target)
				if err != nil {
					return LiveValue{}, err
				}
				if liveTruthy(equal) {
					return num(float64(index)), nil
				}
			}
			return num(-1), nil
		}
	}
	iterate := func(name string, want bool, index bool) func(LiveValue, []LiveValue) (LiveValue, error) {
		return func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
			object, length, err := r.arrayReceiver(name, receiver)
			if err != nil {
				return LiveValue{}, err
			}
			callback := liveArgument(args, 0)
			if !liveIsCallable(callback) {
				return LiveValue{}, r.liveNotAFunction(callback)
			}
			thisArg := liveArgument(args, 1)
			// every/some skip absent indices; find/findIndex visit all of them.
			skipHoles := name == "every" || name == "some"
			for position := 0; float64(position) < length; position++ {
				element, present, err := r.arrayElement(object, position)
				if err != nil {
					return LiveValue{}, err
				}
				if !present {
					if skipHoles {
						continue
					}
					element = LivePrimitive(Undefined())
				}
				verdict, err := liveInvoke(callback, thisArg,
					[]LiveValue{element, num(float64(position)), object})
				if err != nil {
					return LiveValue{}, err
				}
				if liveTruthy(verdict) == want {
					switch name {
					case "every", "some":
						// every stops at the first falsy verdict (false); some
						// at the first truthy one (true). This returned !want,
						// which inverted both (V8: [1].some(()=>true) === true).
						return LivePrimitive(Bool(want)), nil
					case "find":
						return element, nil
					default:
						return num(float64(position)), nil
					}
				}
			}
			switch name {
			case "every", "some":
				// No early exit: every is true, some is false.
				return LivePrimitive(Bool(!want)), nil
			case "find":
				return LivePrimitive(Undefined()), nil
			}
			_ = index
			return num(-1), nil
		}
	}
	methods := []method{
		{"indexOf", 1, search("indexOf", false)},
		{"lastIndexOf", 1, search("lastIndexOf", true)},
		{"every", 1, iterate("every", false, false)},
		{"some", 1, iterate("some", true, false)},
		{"find", 1, iterate("find", true, false)},
		{"findIndex", 1, iterate("findIndex", true, true)},
		{"includes", 1, func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
			object, length, err := r.arrayReceiver("includes", receiver)
			if err != nil {
				return LiveValue{}, err
			}
			target := liveArgument(args, 0)
			if length == 0 {
				return LivePrimitive(Bool(false)), nil
			}
			start := 0.0
			if len(args) > 1 {
				if start, err = r.arrayRelativeIndex(args[1], length); err != nil {
					return LiveValue{}, err
				}
			}
			wanted, err := liveMapKeyOf(target)
			if err != nil {
				return LiveValue{}, err
			}
			for position := int(start); float64(position) < length; position++ {
				// SameValueZero, and an absent index reads as undefined rather
				// than being skipped.
				element, present, err := r.arrayElement(object, position)
				if err != nil {
					return LiveValue{}, err
				}
				if !present {
					element = LivePrimitive(Undefined())
				}
				key, err := liveMapKeyOf(element)
				if err != nil {
					return LiveValue{}, err
				}
				if key == wanted {
					return LivePrimitive(Bool(true)), nil
				}
			}
			return LivePrimitive(Bool(false)), nil
		}},
		{"at", 1, func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
			object, length, err := r.arrayReceiver("at", receiver)
			if err != nil {
				return LiveValue{}, err
			}
			n, err := r.toIntegerOrInfinity(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			if n < 0 {
				n += length
			}
			if n < 0 || n >= length {
				return LivePrimitive(Undefined()), nil
			}
			return object.Object.Get(str(strconv.Itoa(int(n))))
		}},
		{"pop", 0, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
			object, length, err := r.arrayReceiver("pop", receiver)
			if err != nil {
				return LiveValue{}, err
			}
			if length == 0 {
				if err = object.Object.Set(str("length"), num(0)); err != nil {
					return LiveValue{}, err
				}
				return LivePrimitive(Undefined()), nil
			}
			key := str(strconv.Itoa(int(length) - 1))
			value, err := object.Object.Get(key)
			if err != nil {
				return LiveValue{}, err
			}
			if deleter, ok := object.Object.(interface {
				Delete(LiveValue) (bool, error)
			}); ok {
				if _, err = deleter.Delete(key); err != nil {
					return LiveValue{}, err
				}
			}
			if err = object.Object.Set(str("length"), num(length-1)); err != nil {
				return LiveValue{}, err
			}
			return value, nil
		}},
		{"shift", 0, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
			object, length, err := r.arrayReceiver("shift", receiver)
			if err != nil {
				return LiveValue{}, err
			}
			if length == 0 {
				if err = object.Object.Set(str("length"), num(0)); err != nil {
					return LiveValue{}, err
				}
				return LivePrimitive(Undefined()), nil
			}
			first, err := object.Object.Get(str("0"))
			if err != nil {
				return LiveValue{}, err
			}
			deleter, canDelete := object.Object.(interface {
				Delete(LiveValue) (bool, error)
			})
			for position := 1; float64(position) < length; position++ {
				element, present, err := r.arrayElement(object, position)
				if err != nil {
					return LiveValue{}, err
				}
				to := str(strconv.Itoa(position - 1))
				if present {
					if err = object.Object.Set(to, element); err != nil {
						return LiveValue{}, err
					}
					continue
				}
				if canDelete {
					if _, err = deleter.Delete(to); err != nil {
						return LiveValue{}, err
					}
				}
			}
			if canDelete {
				if _, err = deleter.Delete(str(strconv.Itoa(int(length) - 1))); err != nil {
					return LiveValue{}, err
				}
			}
			if err = object.Object.Set(str("length"), num(length-1)); err != nil {
				return LiveValue{}, err
			}
			return first, nil
		}},
		{"reverse", 0, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
			object, length, err := r.arrayReceiver("reverse", receiver)
			if err != nil {
				return LiveValue{}, err
			}
			deleter, canDelete := object.Object.(interface {
				Delete(LiveValue) (bool, error)
			})
			middle := int(length) / 2
			for lower := 0; lower < middle; lower++ {
				upper := int(length) - lower - 1
				lowerValue, lowerPresent, err := r.arrayElement(object, lower)
				if err != nil {
					return LiveValue{}, err
				}
				upperValue, upperPresent, err := r.arrayElement(object, upper)
				if err != nil {
					return LiveValue{}, err
				}
				lowerKey, upperKey := str(strconv.Itoa(lower)), str(strconv.Itoa(upper))
				set := func(key LiveValue, value LiveValue, present bool) error {
					if present {
						return object.Object.Set(key, value)
					}
					if canDelete {
						_, err := deleter.Delete(key)
						return err
					}
					return nil
				}
				if err = set(lowerKey, upperValue, upperPresent); err != nil {
					return LiveValue{}, err
				}
				if err = set(upperKey, lowerValue, lowerPresent); err != nil {
					return LiveValue{}, err
				}
			}
			return object, nil
		}},
		{"fill", 1, func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
			object, length, err := r.arrayReceiver("fill", receiver)
			if err != nil {
				return LiveValue{}, err
			}
			value := liveArgument(args, 0)
			start, end := 0.0, length
			if len(args) > 1 {
				if start, err = r.arrayRelativeIndex(args[1], length); err != nil {
					return LiveValue{}, err
				}
			}
			if len(args) > 2 && !liveNullish(args[2]) {
				if end, err = r.arrayRelativeIndex(args[2], length); err != nil {
					return LiveValue{}, err
				}
			}
			for position := int(start); float64(position) < math.Min(end, length); position++ {
				if err = object.Object.Set(str(strconv.Itoa(position)), value); err != nil {
					return LiveValue{}, err
				}
			}
			return object, nil
		}},
		{"reduceRight", 1, func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
			object, length, err := r.arrayReceiver("reduceRight", receiver)
			if err != nil {
				return LiveValue{}, err
			}
			callback := liveArgument(args, 0)
			if !liveIsCallable(callback) {
				return LiveValue{}, r.liveNotAFunction(callback)
			}
			position := int(length) - 1
			var accumulator LiveValue
			if len(args) > 1 {
				accumulator = args[1]
			} else {
				found := false
				for ; !found && position >= 0; position-- {
					element, present, err := r.arrayElement(object, position)
					if err != nil {
						return LiveValue{}, err
					}
					if present {
						accumulator, found = element, true
					}
				}
				if !found {
					return LiveValue{}, r.Coercion.typeError("Reduce of empty array with no initial value")
				}
			}
			for ; position >= 0; position-- {
				element, present, err := r.arrayElement(object, position)
				if err != nil {
					return LiveValue{}, err
				}
				if !present {
					continue
				}
				if accumulator, err = liveInvoke(callback, LivePrimitive(Undefined()),
					[]LiveValue{accumulator, element, num(float64(position)), object}); err != nil {
					return LiveValue{}, err
				}
			}
			return accumulator, nil
		}},
		{"flat", 0, func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
			object, length, err := r.arrayReceiver("flat", receiver)
			if err != nil {
				return LiveValue{}, err
			}
			depth := 1.0
			if len(args) > 0 && !liveNullish(args[0]) {
				if depth, err = r.toIntegerOrInfinity(args[0]); err != nil {
					return LiveValue{}, err
				}
			}
			out, err := r.newArray(nil)
			if err != nil {
				return LiveValue{}, err
			}
			written := 0
			var flatten func(source LiveValue, sourceLength float64, remaining float64) error
			flatten = func(source LiveValue, sourceLength float64, remaining float64) error {
				for position := 0; float64(position) < sourceLength; position++ {
					element, present, err := r.arrayElement(source, position)
					if err != nil {
						return err
					}
					if !present {
						continue
					}
					nested := false
					if remaining > 0 && element.Object != nil {
						if _, ok := element.Object.(*LiveArray); ok {
							nested = true
						}
					}
					if nested {
						inner, err := r.lengthOf(element.Object)
						if err != nil {
							return err
						}
						if err = flatten(element, inner, remaining-1); err != nil {
							return err
						}
						continue
					}
					if err = r.createDataProperty(out.Object, str(strconv.Itoa(written)), element); err != nil {
						return err
					}
					written++
				}
				return nil
			}
			if err = flatten(object, length, depth); err != nil {
				return LiveValue{}, err
			}
			return out, nil
		}},
	}
	for _, item := range methods {
		body := item.body
		f, err := r.NativeFunction(item.name, item.length, false, body)
		if err != nil {
			return err
		}
		if err = r.define(r.ArrayPrototype, item.name, LiveValue{Object: f}); err != nil {
			return err
		}
	}
	// entries yields [index, value] pairs from the live array.
	entries, err := r.NativeFunction("entries", 0, false, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
		object, err := r.ToObject(receiver)
		if err != nil {
			return LiveValue{}, err
		}
		o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ArrayIteratorPrototype}, r.Coercion)
		if err != nil {
			return LiveValue{}, err
		}
		it := &LiveArrayIterator{LiveOrdinaryObject: o, iterated: object.Object, pairs: true}
		o.identity = it
		return LiveValue{Object: it}, nil
	})
	if err != nil {
		return err
	}
	return r.define(r.ArrayPrototype, "entries", LiveValue{Object: entries})
}
