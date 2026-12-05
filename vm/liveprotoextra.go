package vm

import (
	"math"
	"math/big"
	"strconv"
	"strings"
)

// Array.prototype.keys/filter/reduce and Number.prototype.toFixed. The 904
// program reads all four. Behaviour and error wording were recorded by running
// the ORIGINAL engines over a fixed case matrix
// (vm/testdata/liveprotoextra-original.json); Node is the baseline.

// liveNotAFunction is V8's wording for a non-callable callback passed to an
// Array method: "number 1 is not a function".
func (r *LiveCoreRealm) liveNotAFunction(v LiveValue) error {
	text := "undefined"
	if rendered, err := r.Coercion.ToString(v); err == nil {
		text = rendered
	}
	kind := "object"
	if v.Object == nil && v.Symbol == nil {
		kind = typeOf(v.Primitive)
	} else if v.Symbol != nil {
		kind = "symbol"
	} else if _, ok := v.Object.(LiveCallable); ok {
		kind = "function"
	}
	return r.Coercion.typeError(kind + " " + text + " is not a function")
}

func (r *LiveCoreRealm) arrayKeys(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
	object, err := r.ToObject(receiver)
	if err != nil {
		return LiveValue{}, err
	}
	o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ArrayIteratorPrototype}, r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	it := &LiveArrayIterator{LiveOrdinaryObject: o, iterated: object.Object, keys: true}
	o.identity = it
	return LiveValue{Object: it}, nil
}

func (r *LiveCoreRealm) arrayFilter(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if liveNullish(receiver) {
		return LiveValue{}, r.Coercion.typeError("Array.prototype.filter called on null or undefined")
	}
	object, err := r.ToObject(receiver)
	if err != nil {
		return LiveValue{}, err
	}
	length, err := r.lengthOf(object.Object)
	if err != nil {
		return LiveValue{}, err
	}
	callback := liveArgument(args, 0)
	if !liveIsCallable(callback) {
		return LiveValue{}, r.liveNotAFunction(callback)
	}
	thisArg := liveArgument(args, 1)
	out, err := r.newArray(nil)
	if err != nil {
		return LiveValue{}, err
	}
	kept := 0
	for index := 0; float64(index) < length; index++ {
		key := LivePrimitive(String(strconv.Itoa(index)))
		present, err := object.Object.Has(key)
		if err != nil {
			return LiveValue{}, err
		}
		if !present {
			continue
		}
		element, err := object.Object.Get(key)
		if err != nil {
			return LiveValue{}, err
		}
		selected, err := liveInvoke(callback, thisArg,
			[]LiveValue{element, LivePrimitive(Number(float64(index))), object})
		if err != nil {
			return LiveValue{}, err
		}
		if !liveTruthy(selected) {
			continue
		}
		if err = r.createDataProperty(out.Object, LivePrimitive(String(strconv.Itoa(kept))), element); err != nil {
			return LiveValue{}, err
		}
		kept++
	}
	return out, nil
}

func (r *LiveCoreRealm) arrayReduce(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if liveNullish(receiver) {
		return LiveValue{}, r.Coercion.typeError("Array.prototype.reduce called on null or undefined")
	}
	object, err := r.ToObject(receiver)
	if err != nil {
		return LiveValue{}, err
	}
	length, err := r.lengthOf(object.Object)
	if err != nil {
		return LiveValue{}, err
	}
	callback := liveArgument(args, 0)
	if !liveIsCallable(callback) {
		return LiveValue{}, r.liveNotAFunction(callback)
	}
	index := 0
	var accumulator LiveValue
	if len(args) > 1 {
		accumulator = args[1]
	} else {
		found := false
		for ; !found && float64(index) < length; index++ {
			key := LivePrimitive(String(strconv.Itoa(index)))
			present, err := object.Object.Has(key)
			if err != nil {
				return LiveValue{}, err
			}
			if !present {
				continue
			}
			if accumulator, err = object.Object.Get(key); err != nil {
				return LiveValue{}, err
			}
			found = true
		}
		if !found {
			return LiveValue{}, r.Coercion.typeError("Reduce of empty array with no initial value")
		}
	}
	for ; float64(index) < length; index++ {
		key := LivePrimitive(String(strconv.Itoa(index)))
		present, err := object.Object.Has(key)
		if err != nil {
			return LiveValue{}, err
		}
		if !present {
			continue
		}
		element, err := object.Object.Get(key)
		if err != nil {
			return LiveValue{}, err
		}
		accumulator, err = liveInvoke(callback, LivePrimitive(Undefined()),
			[]LiveValue{accumulator, element, LivePrimitive(Number(float64(index))), object})
		if err != nil {
			return LiveValue{}, err
		}
	}
	return accumulator, nil
}

// numberToFixed rounds on the EXACT binary value of the double, with ties going
// to the larger n as the specification requires. strconv rounds ties to even,
// which gives "2" where the original gives "3" for (2.5).toFixed(0).
func (r *LiveCoreRealm) numberToFixed(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	value := receiver
	if receiver.Object != nil {
		box, ok := receiver.Object.(*LiveBox)
		if !ok || box.value.Primitive.Kind != KindNumber {
			return LiveValue{}, r.Coercion.typeError("Number.prototype.toFixed requires that 'this' be a Number")
		}
		value = box.value
	} else if receiver.Symbol != nil || receiver.Primitive.Kind != KindNumber {
		return LiveValue{}, r.Coercion.typeError("Number.prototype.toFixed requires that 'this' be a Number")
	}
	digits, err := r.toIntegerOrInfinity(liveArgument(args, 0))
	if err != nil {
		return LiveValue{}, err
	}
	if math.IsNaN(digits) || math.IsInf(digits, 0) || digits < 0 || digits > 100 {
		return LiveValue{}, r.Coercion.rangeError("toFixed() digits argument must be between 0 and 100")
	}
	x := value.Primitive.Num
	if math.IsNaN(x) {
		return LivePrimitive(String("NaN")), nil
	}
	sign := ""
	if x < 0 {
		sign, x = "-", -x
	}
	if x >= 1e21 {
		return LivePrimitive(String(sign + toString(Number(x)))), nil
	}
	f := int(digits)
	exact := new(big.Rat).SetFloat64(x)
	if exact == nil {
		return LivePrimitive(String(sign + toString(Number(x)))), nil
	}
	scale := new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(f)), nil))
	scaled := new(big.Rat).Mul(exact, scale)
	// n = floor(scaled + 1/2): ties land on the larger integer, as specified.
	scaled.Add(scaled, big.NewRat(1, 2))
	n := new(big.Int).Div(scaled.Num(), scaled.Denom())
	text := n.String()
	if f == 0 {
		return LivePrimitive(String(sign + text)), nil
	}
	if len(text) <= f {
		text = strings.Repeat("0", f-len(text)+1) + text
	}
	return LivePrimitive(String(sign + text[:len(text)-f] + "." + text[len(text)-f:])), nil
}

func (r *LiveCoreRealm) installProtoExtras() error {
	for _, item := range []struct {
		name   string
		length float64
		body   func(LiveValue, []LiveValue) (LiveValue, error)
	}{
		{"keys", 0, r.arrayKeys},
		{"filter", 1, r.arrayFilter},
		{"reduce", 1, r.arrayReduce},
	} {
		f, err := r.NativeFunction(item.name, item.length, false, item.body)
		if err != nil {
			return err
		}
		if err = r.define(r.ArrayPrototype, item.name, LiveValue{Object: f}); err != nil {
			return err
		}
	}
	toFixed, err := r.NativeFunction("toFixed", 1, false, r.numberToFixed)
	if err != nil {
		return err
	}
	return r.define(r.NumberPrototype, "toFixed", LiveValue{Object: toFixed})
}
