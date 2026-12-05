package vm

import (
	"fmt"
	"math"
	"strconv"
)

// LiveBox retains the intrinsic primitive slot independently of mutable own
// properties. String indices and length use actual immutable data descriptors.
type LiveBox struct {
	*LiveOrdinaryObject
	value LiveValue
}

func (r *LiveCoreRealm) newBox(value, prototype LiveValue) (*LiveBox, error) {
	o, err := NewLiveOrdinaryObject(prototype, r.Coercion)
	if err != nil {
		return nil, err
	}
	box := &LiveBox{LiveOrdinaryObject: o, value: value}
	o.identity = box
	if value.Symbol == nil && value.Primitive.Kind == KindString {
		units := UTF16Units(value.Primitive.Str)
		for i, u := range units {
			if _, err = o.DefineOwnProperty(LivePrimitive(String(strconv.Itoa(i))), LiveProperty{Value: LivePrimitive(String(UTF16String([]uint16{u}))), Enumerable: true}); err != nil {
				return nil, err
			}
		}
		if _, err = o.DefineOwnProperty(LivePrimitive(String("length")), LiveProperty{Value: LivePrimitive(Number(float64(len(units))))}); err != nil {
			return nil, err
		}
	}
	return box, nil
}
func (r *LiveCoreRealm) ToObject(value LiveValue) (LiveValue, error) {
	if value.Object != nil {
		return value, nil
	}
	if liveNullish(value) {
		// V8.s wording, observed in Node (liveerrorwording-original.json).
		return LiveValue{}, r.Coercion.typeError("Cannot convert undefined or null to object")
	}
	var prototype LiveObject
	if value.Symbol != nil {
		prototype = r.SymbolPrototype
	} else {
		switch value.Primitive.Kind {
		case KindString:
			prototype = r.StringPrototype
		case KindNumber:
			prototype = r.NumberPrototype
		case KindBoolean:
			prototype = r.BooleanPrototype
		default:
			return LiveValue{}, fmt.Errorf("primitive boxing kind is not implemented")
		}
	}
	if prototype == nil {
		return LiveValue{}, fmt.Errorf("primitive boxing prototype is not initialized")
	}
	box, err := r.newBox(value, LiveValue{Object: prototype})
	return LiveValue{Object: box}, err
}
func (r *LiveCoreRealm) GetProperty(base, key LiveValue) (LiveValue, error) {
	if base.Object != nil {
		return base.Object.Get(key)
	}
	if liveNullish(base) {
		return LiveValue{}, r.liveV8NullishAccess(base, key, false)
	}
	// GetV on a primitive string does not expose its temporary wrapper. Its
	// immutable own properties are length and the canonical character indices;
	// other properties come from String.prototype with the primitive receiver.
	// Materializing one descriptor per character here made a single .slice or
	// .length read on a 40 KB string allocate tens of thousands of properties.
	// Explicit ToObject calls still produce the fully observable String box.
	if base.Symbol == nil && base.Primitive.Kind == KindString {
		if r.StringPrototype == nil {
			return LiveValue{}, fmt.Errorf("primitive boxing prototype is not initialized")
		}
		propertyKey, err := r.Coercion.ToPropertyKey(key)
		if err != nil {
			return LiveValue{}, err
		}
		if propertyKey.Symbol == nil {
			name := propertyKey.Primitive.Str
			if name == "length" {
				return LivePrimitive(Number(float64(len(r.stringUnits(base.Primitive.Str))))), nil
			}
			if index, err := strconv.ParseUint(name, 10, 64); err == nil && strconv.FormatUint(index, 10) == name {
				units := r.stringUnits(base.Primitive.Str)
				if index < uint64(len(units)) {
					return LivePrimitive(String(UTF16String([]uint16{units[index]}))), nil
				}
			}
		}
		return r.StringPrototype.GetWithReceiver(propertyKey, base)
	}
	object, err := r.ToObject(base)
	if err != nil {
		return LiveValue{}, err
	}
	key, err = r.Coercion.ToPropertyKey(key)
	if err != nil {
		return LiveValue{}, err
	}
	getter, ok := object.Object.(LiveReceiverGetter)
	if !ok {
		return LiveValue{}, fmt.Errorf("primitive wrapper lacks receiver-preserving Get")
	}
	return getter.GetWithReceiver(key, base)
}
func (r *LiveCoreRealm) SetProperty(base, key, value LiveValue) error {
	if base.Object != nil {
		return base.Object.Set(key, value)
	}
	if liveNullish(base) {
		return r.liveV8NullishAccess(base, key, true)
	}
	object, err := r.ToObject(base)
	if err != nil {
		return err
	}
	key, err = r.Coercion.ToPropertyKey(key)
	if err != nil {
		return err
	}
	setter, ok := object.Object.(LiveReceiverSetter)
	if !ok {
		return fmt.Errorf("primitive wrapper lacks receiver-preserving Set")
	}
	_, err = setter.SetWithReceiver(key, value, base)
	return err
}

// liveBoxTypeName names the wrapper type for V8.s receiver message.
func liveBoxTypeName(kind Kind, symbol bool) string {
	if symbol {
		return "Symbol"
	}
	switch kind {
	case KindBoolean:
		return "Boolean"
	case KindNumber:
		return "Number"
	case KindString:
		return "String"
	}
	return "Object"
}

// unbox returns the wrapped primitive, or V8.s exact receiver TypeError:
// "String.prototype.toString requires that .this. be a String" (observed in
// vm/testdata/liveerrorwording-original.json).
func (r *LiveCoreRealm) unbox(value LiveValue, kind Kind, symbol bool, method string) (LiveValue, error) {
	if box, ok := value.Object.(*LiveBox); ok {
		value = box.value
	}
	if value.Object == nil && ((symbol && value.Symbol != nil) || (!symbol && value.Symbol == nil && value.Primitive.Kind == kind)) {
		return value, nil
	}
	name := liveBoxTypeName(kind, symbol)
	return LiveValue{}, r.Coercion.typeError(name + ".prototype." + method + " requires that 'this' be a " + name)
}

func (r *LiveCoreRealm) installBoxing() error {
	var err error
	r.BooleanPrototype, err = r.newBox(LivePrimitive(Bool(false)), LiveValue{Object: r.ObjectPrototype})
	if err != nil {
		return err
	}
	r.NumberPrototype, err = r.newBox(LivePrimitive(Number(0)), LiveValue{Object: r.ObjectPrototype})
	if err != nil {
		return err
	}
	r.StringPrototype, err = r.newBox(LivePrimitive(String("")), LiveValue{Object: r.ObjectPrototype})
	if err != nil {
		return err
	}
	r.SymbolPrototype, err = NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	r.Functions.Box = r.ToObject
	r.Boolean, err = r.NativeFunction("Boolean", 1, true, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		return LivePrimitive(Bool(liveTruthy(liveArgument(args, 0)))), nil
	})
	if err != nil {
		return err
	}
	r.Number, err = r.NativeFunction("Number", 1, true, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		if len(args) == 0 {
			return LivePrimitive(Number(0)), nil
		}
		n, err := r.Coercion.ToNumber(args[0])
		return LivePrimitive(Number(n)), err
	})
	if err != nil {
		return err
	}
	r.String, err = r.NativeFunction("String", 1, true, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		if len(args) == 0 {
			return LivePrimitive(String("")), nil
		}
		if args[0].Symbol != nil {
			return LivePrimitive(String("Symbol(" + args[0].Symbol.Description() + ")")), nil
		}
		s, err := r.Coercion.ToString(args[0])
		return LivePrimitive(String(s)), err
	})
	if err != nil {
		return err
	}
	for _, item := range []struct {
		name        string
		constructor *LiveFunction
		prototype   *LiveBox
	}{{"Boolean", r.Boolean, r.BooleanPrototype}, {"Number", r.Number, r.NumberPrototype}, {"String", r.String, r.StringPrototype}} {
		if _, err = item.constructor.DefineOwnProperty(LivePrimitive(String("prototype")), LiveProperty{Value: LiveValue{Object: item.prototype}}); err != nil {
			return err
		}
		if err = r.define(item.prototype, "constructor", LiveValue{Object: item.constructor}); err != nil {
			return err
		}
		if err = r.define(r.Global, item.name, LiveValue{Object: item.constructor}); err != nil {
			return err
		}
		constructor, prototype, name := item.constructor, item.prototype, item.name
		constructor.construct = func(args []LiveValue) (LiveValue, error) {
			if name == "String" && len(args) > 0 && args[0].Symbol != nil {
				return LiveValue{}, r.Coercion.typeError("cannot construct String from Symbol")
			}
			value, err := constructor.Call(LivePrimitive(Undefined()), args)
			if err != nil {
				return LiveValue{}, err
			}
			box, err := r.newBox(value, LiveValue{Object: prototype})
			return LiveValue{Object: box}, err
		}
	}
	for _, item := range []struct {
		prototype LiveObject
		kind      Kind
		symbol    bool
	}{{r.BooleanPrototype, KindBoolean, false}, {r.NumberPrototype, KindNumber, false}, {r.StringPrototype, KindString, false}, {r.SymbolPrototype, KindUndefined, true}} {
		prototype, kind, symbol := item.prototype, item.kind, item.symbol
		method, err := r.NativeFunction("valueOf", 0, false, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
			return r.unbox(receiver, kind, symbol, "valueOf")
		})
		if err != nil {
			return err
		}
		if err = r.define(prototype, "valueOf", LiveValue{Object: method}); err != nil {
			return err
		}
		methodLength := 0.
		if kind == KindNumber {
			methodLength = 1
		}
		method, err = r.NativeFunction("toString", methodLength, false, func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
			value, err := r.unbox(receiver, kind, symbol, "toString")
			if err != nil {
				return LiveValue{}, err
			}
			if symbol {
				return LivePrimitive(String("Symbol(" + value.Symbol.Description() + ")")), nil
			}
			if kind == KindNumber && liveDefined(liveArgument(args, 0)) {
				n, err := r.Coercion.ToNumber(args[0])
				if err != nil {
					return LiveValue{}, err
				}
				if math.IsNaN(n) {
					n = 0
				}
				n = math.Trunc(n)
				if n < 2 || n > 36 {
					return LiveValue{}, r.Coercion.rangeError("invalid number radix")
				}
				if n != 10 {
					f, err := r.unbox(value, KindNumber, false, "toString")
					if err != nil {
						return LiveValue{}, err
					}
					x := f.Primitive.Num
					if math.IsNaN(x) {
						return LivePrimitive(String("NaN")), nil
					}
					if math.IsInf(x, 1) {
						return LivePrimitive(String("Infinity")), nil
					}
					if math.IsInf(x, -1) {
						return LivePrimitive(String("-Infinity")), nil
					}
					return LivePrimitive(String(liveDoubleToRadix(x, int(n)))), nil
				}
			}
			text, err := r.Coercion.ToString(value)
			return LivePrimitive(String(text)), err
		})
		if err != nil {
			return err
		}
		if err = r.define(prototype, "toString", LiveValue{Object: method}); err != nil {
			return err
		}
	}
	// Symbol methods require their intrinsic slot even though Symbol.prototype
	// itself deliberately has no such slot.
	description, err := r.NativeFunction("get description", 0, false, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
		value, err := r.unbox(receiver, KindUndefined, true, "description")
		if err != nil {
			return LiveValue{}, err
		}
		if !value.Symbol.HasDescription() {
			return LivePrimitive(Undefined()), nil
		}
		return LivePrimitive(String(value.Symbol.Description())), nil
	})
	if err != nil {
		return err
	}
	if _, err = r.SymbolPrototype.DefineOwnProperty(LivePrimitive(String("description")), LiveProperty{Accessor: true, Getter: LiveValue{Object: description}, Configurable: true}); err != nil {
		return err
	}
	primitive, err := r.NativeFunction("[Symbol.toPrimitive]", 1, false, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
		return r.unbox(receiver, KindUndefined, true, "valueOf")
	})
	if err != nil {
		return err
	}
	if _, err = r.SymbolPrototype.DefineOwnProperty(LiveToPrimitiveKey(), LiveProperty{Value: LiveValue{Object: primitive}, Configurable: true}); err != nil {
		return err
	}
	if _, err = r.SymbolPrototype.DefineOwnProperty(LiveToStringTagKey(), LiveProperty{Value: LivePrimitive(String("Symbol")), Configurable: true}); err != nil {
		return err
	}
	fromCharCode, err := r.NativeFunction("fromCharCode", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		units := make([]uint16, 0, len(args))
		for _, value := range args {
			n, err := r.Coercion.ToNumber(value)
			if err != nil {
				return LiveValue{}, err
			}
			units = append(units, uint16(toUint32(n)))
		}
		return LivePrimitive(String(UTF16String(units))), nil
	})
	if err != nil {
		return err
	}
	if err = r.define(r.String, "fromCharCode", LiveValue{Object: fromCharCode}); err != nil {
		return err
	}
	valueOf, err := r.NativeFunction("valueOf", 0, false, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) { return r.ToObject(receiver) })
	if err != nil {
		return err
	}
	if err = r.define(r.ObjectPrototype, "valueOf", LiveValue{Object: valueOf}); err != nil {
		return err
	}
	hasOwn, err := r.NativeFunction("hasOwnProperty", 1, false, func(receiver LiveValue, args []LiveValue) (LiveValue, error) {
		key, err := r.Coercion.ToPropertyKey(liveArgument(args, 0))
		if err != nil {
			return LiveValue{}, err
		}
		object, err := r.ToObject(receiver)
		if err != nil {
			return LiveValue{}, err
		}
		owner, ok := object.Object.(LiveOwnPropertyObject)
		if !ok {
			return LiveValue{}, fmt.Errorf("hasOwnProperty target lacks descriptor host")
		}
		_, present, err := owner.OwnProperty(key)
		return LivePrimitive(Bool(present)), err
	})
	if err != nil {
		return err
	}
	if err = r.define(r.ObjectPrototype, "hasOwnProperty", LiveValue{Object: hasOwn}); err != nil {
		return err
	}
	toString, err := r.NativeFunction("toString", 0, false, r.objectToString)
	if err != nil {
		return err
	}
	if err = r.define(r.ObjectPrototype, "toString", LiveValue{Object: toString}); err != nil {
		return err
	}
	functionToString, err := r.NativeFunction("toString", 0, false, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
		if !liveIsCallable(receiver) {
			// V8.s wording, observed in Node.
			// V8 names this frame by the receiver: "toString" for undefined/null,
			// "Number.toString" for 1 (real Chrome 155, twitch /tl rows).
			r.nativeTop = liveV8ReceiverFrame(receiver, "toString")
			defer func() { r.nativeTop = "" }()
			return LiveValue{}, r.Coercion.typeError("Function.prototype.toString requires that 'this' be a Function")
		}
		function, ok := receiver.Object.(interface{ FunctionSource() string })
		if !ok || function.FunctionSource() == "" {
			name, _ := receiver.Object.Get(LivePrimitive(String("name")))
			return LiveValue{}, fmt.Errorf("callable source reflection is not installed (%T name %q)", receiver.Object, name.Primitive.Str)
		}
		return LivePrimitive(String(function.FunctionSource())), nil
	})
	if err != nil {
		return err
	}
	if err = r.define(r.FunctionPrototype, "toString", LiveValue{Object: functionToString}); err != nil {
		return err
	}
	r.Math, err = NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	if _, err = r.Math.DefineOwnProperty(LivePrimitive(String("SQRT2")), LiveProperty{Value: LivePrimitive(Number(math.Sqrt2))}); err != nil {
		return err
	}
	return r.define(r.Global, "Math", LiveValue{Object: r.Math})
}

func (r *LiveCoreRealm) objectToString(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
	if liveNullish(receiver) {
		if receiver.Primitive.Kind == KindNull {
			return LivePrimitive(String("[object Null]")), nil
		}
		return LivePrimitive(String("[object Undefined]")), nil
	}
	object, err := r.ToObject(receiver)
	if err != nil {
		return LiveValue{}, err
	}
	tag := "Object"
	if box, ok := object.Object.(*LiveBox); ok {
		if box.value.Symbol != nil {
			tag = "Symbol"
		} else {
			switch box.value.Primitive.Kind {
			case KindBoolean:
				tag = "Boolean"
			case KindNumber:
				tag = "Number"
			case KindString:
				tag = "String"
			}
		}
	} else if liveIsCallable(object) {
		tag = "Function"
	} else if _, ok := object.Object.(*LiveArray); ok {
		tag = "Array"
	} else if _, ok := object.Object.(*LiveErrorObject); ok {
		tag = "Error"
	} else if _, ok := object.Object.(*LiveDateObject); ok {
		tag = "Date"
	}
	value, err := object.Object.Get(LiveToStringTagKey())
	if err != nil {
		return LiveValue{}, err
	}
	if value.Object == nil && value.Symbol == nil && value.Primitive.Kind == KindString {
		tag = value.Primitive.Str
	}
	return LivePrimitive(String("[object " + tag + "]")), nil
}

// liveV8NullishAccess reproduces the Node v24 / V8 TypeError text for a
// property access on undefined or null, observed in
// evidence/2026-10-17/messages/original/ (goja and QJS word it differently;
// Chrome's V8 is the target). The key is described without conversion: an
// object key omits the "(reading ...)" suffix, exactly as observed.
func (r *LiveCoreRealm) liveV8NullishAccess(base, key_ LiveValue, set bool) error {
	what := "undefined"
	if base.Primitive.Kind == KindNull {
		what = "null"
	}
	verb, action := "read", "reading"
	if set {
		verb, action = "set", "setting"
	}
	message := "Cannot " + verb + " properties of " + what
	switch {
	case key_.Symbol != nil:
		message += " (" + action + " 'Symbol(" + key_.Symbol.Description() + ")')"
	case key_.Object == nil:
		message += " (" + action + " '" + toString(key_.Primitive) + "')"
	}
	// Attribution hook. A caught `Cannot read properties of undefined` lands
	// in the fingerprint as a recorded row, and the message names the KEY but
	// never the expression that produced the undefined base. These throws also
	// do not all reach the kernel step recorder, so a host that wants to know
	// which receiver was missing has nowhere else to look. The hook is nil
	// unless research code installs one, and it cannot change the result.
	if r.NullishAccessHook != nil {
		key := ""
		switch {
		case key_.Symbol != nil:
			key = "Symbol(" + key_.Symbol.Description() + ")"
		case key_.Object == nil:
			key = toString(key_.Primitive)
		}
		r.NullishAccessHook(key, what, set)
	}
	return r.Coercion.typeError(message)
}
