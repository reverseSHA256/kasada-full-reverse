package vm

import (
	"fmt"
	"strconv"
)

// These algorithms use the object's internal operation boundaries. They do
// not emulate a browser object model.
func liveOwnDescriptor(object LiveObject, key LiveValue) (LiveProperty, bool, error) {
	owner, ok := object.(interface {
		OwnProperty(LiveValue) (LiveProperty, bool, error)
	})
	if !ok {
		return LiveProperty{}, false, fmt.Errorf("object lacks own descriptor host")
	}
	return owner.OwnProperty(key)
}
func liveOwnKeys(object LiveObject) ([]LiveValue, error) {
	owner, ok := object.(interface{ OrdinaryOwnKeys() ([]LiveValue, error) })
	if !ok {
		return nil, fmt.Errorf("object lacks own-key host")
	}
	return owner.OrdinaryOwnKeys()
}
func livePrototype(object LiveObject) (LiveValue, error) {
	owner, ok := object.(LivePrototypeObject)
	if !ok {
		return LiveValue{}, fmt.Errorf("object lacks prototype host")
	}
	return owner.GetPrototypeOf()
}
func liveSetPrototype(object LiveObject, prototype LiveValue) (bool, error) {
	owner, ok := object.(interface{ SetPrototypeOf(LiveValue) (bool, error) })
	if !ok {
		return false, fmt.Errorf("object lacks prototype mutation host")
	}
	return owner.SetPrototypeOf(prototype)
}

// Exotic hosts can supply fallible operations without being mistaken for
// ordinary storage. Legacy ordinary objects keep their existing public API.
type LiveExtensibilityHost interface {
	InternalIsExtensible() (bool, error)
	InternalPreventExtensions() (bool, error)
}

func liveExtensible(object LiveObject) (bool, error) {
	if host, ok := object.(LiveExtensibilityHost); ok {
		return host.InternalIsExtensible()
	}
	if host, ok := object.(interface{ IsExtensible() bool }); ok {
		return host.IsExtensible(), nil
	}
	return false, fmt.Errorf("object lacks extensibility host")
}
func livePreventExtensions(object LiveObject) (bool, error) {
	if host, ok := object.(LiveExtensibilityHost); ok {
		return host.InternalPreventExtensions()
	}
	if host, ok := object.(interface{ PreventExtensions() }); ok {
		host.PreventExtensions()
		return true, nil
	}
	return false, fmt.Errorf("object lacks prevent-extensions host")
}

func (r *LiveCoreRealm) propertyDescriptorValue(d LiveProperty, exists bool) (LiveValue, error) {
	if !exists {
		return LivePrimitive(Undefined()), nil
	}
	o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	type field struct {
		name  string
		value LiveValue
	}
	fields := []field{}
	if d.Accessor {
		fields = append(fields, field{"get", d.Getter}, field{"set", d.Setter})
	} else {
		fields = append(fields, field{"value", d.Value}, field{"writable", LivePrimitive(Bool(d.Writable))})
	}
	fields = append(fields, field{"enumerable", LivePrimitive(Bool(d.Enumerable))}, field{"configurable", LivePrimitive(Bool(d.Configurable))})
	for _, f := range fields {
		if _, err := o.DefineOwnProperty(LivePrimitive(String(f.name)), LiveProperty{Value: f.value, Writable: true, Enumerable: true, Configurable: true}); err != nil {
			return LiveValue{}, err
		}
	}
	return LiveValue{Object: o}, nil
}

func (r *LiveCoreRealm) defineProperties(target, properties LiveValue) (LiveValue, error) {
	attributes, err := r.ToObject(properties)
	if err != nil {
		return LiveValue{}, err
	}
	keys, err := liveOwnKeys(attributes.Object)
	if err != nil {
		return LiveValue{}, err
	}
	type definition struct {
		key    LiveValue
		update LivePropertyUpdate
	}
	definitions := []definition{}
	for _, key := range keys {
		d, present, err := liveOwnDescriptor(attributes.Object, key)
		if err != nil {
			return LiveValue{}, err
		}
		if !present || !d.Enumerable {
			continue
		}
		value, err := attributes.Object.Get(key)
		if err != nil {
			return LiveValue{}, err
		}
		update, err := LiveToPropertyDescriptor(value, r.Coercion)
		if err != nil {
			return LiveValue{}, err
		}
		definitions = append(definitions, definition{key, update})
	}
	// All descriptor conversions precede every target definition. Once writes
	// start, a later failure retains the effects of earlier definitions.
	for _, d := range definitions {
		ok, err := liveDefinePropertyUpdate(target.Object, d.key, d.update)
		if err != nil {
			return LiveValue{}, err
		}
		if !ok {
			return LiveValue{}, r.Coercion.typeError("cannot define property")
		}
	}
	return target, nil
}

func (r *LiveCoreRealm) objectKeys(value LiveValue, mode string) (LiveValue, error) {
	object, err := r.ToObject(value)
	if err != nil {
		return LiveValue{}, err
	}
	keys, err := liveOwnKeys(object.Object)
	if err != nil {
		return LiveValue{}, err
	}
	values := []LiveValue{}
	for _, key := range keys {
		if mode == "ownKeys" || mode == "getOwnPropertyNames" && key.Symbol == nil || mode == "getOwnPropertySymbols" && key.Symbol != nil {
			values = append(values, key)
			continue
		}
		if mode == "getOwnPropertyNames" || mode == "getOwnPropertySymbols" || key.Symbol != nil {
			continue
		}
		d, present, err := liveOwnDescriptor(object.Object, key)
		if err != nil {
			return LiveValue{}, err
		}
		if !present || !d.Enumerable {
			continue
		}
		value := key
		if mode != "keys" {
			value, err = object.Object.Get(key)
			if err != nil {
				return LiveValue{}, err
			}
			if mode == "entries" {
				value, err = r.arrayValues([]LiveValue{key, value})
				if err != nil {
					return LiveValue{}, err
				}
			}
		}
		values = append(values, value)
	}
	return r.arrayValues(values)
}

func (r *LiveCoreRealm) integrity(value LiveValue, freeze, test bool) (LiveValue, error) {
	if value.Object == nil {
		if test {
			return LivePrimitive(Bool(true)), nil
		}
		return value, nil
	}
	var ok bool
	var err error
	if test {
		ok, err = liveExtensible(value.Object)
		if err != nil {
			return LiveValue{}, err
		}
		if ok {
			return LivePrimitive(Bool(false)), nil
		}
	} else {
		ok, err = livePreventExtensions(value.Object)
		if err != nil {
			return LiveValue{}, err
		}
		if !ok {
			return LiveValue{}, r.Coercion.typeError("cannot prevent extensions")
		}
	}
	keys, err := liveOwnKeys(value.Object)
	if err != nil {
		return LiveValue{}, err
	}
	for _, key := range keys {
		update := LivePropertyUpdate{HasConfigurable: true}
		if test || freeze {
			d, exists, err := liveOwnDescriptor(value.Object, key)
			if err != nil {
				return LiveValue{}, err
			}
			if !exists {
				continue
			}
			if test {
				if d.Configurable || freeze && !d.Accessor && d.Writable {
					return LivePrimitive(Bool(false)), nil
				}
				continue
			}
			update.HasWritable = !d.Accessor
		}
		ok, err := liveDefinePropertyUpdate(value.Object, key, update)
		if err != nil {
			return LiveValue{}, err
		}
		if !ok {
			return LiveValue{}, r.Coercion.typeError("cannot set integrity level")
		}
	}
	if test {
		return LivePrimitive(Bool(true)), nil
	}
	return value, nil
}

func (r *LiveCoreRealm) installReflection() error {
	reflectObject, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	if err = r.define(r.Global, "Reflect", LiveValue{Object: reflectObject}); err != nil {
		return err
	}
	install := func(owner LiveObject, name string, length int, body func(LiveValue, []LiveValue) (LiveValue, error)) error {
		f, err := r.NativeFunction(name, float64(length), false, body)
		if err != nil {
			return err
		}
		return r.define(owner, name, LiveValue{Object: f})
	}
	for _, name := range []string{"get", "set", "has", "deleteProperty", "defineProperty", "getOwnPropertyDescriptor", "ownKeys", "getPrototypeOf", "setPrototypeOf", "isExtensible", "preventExtensions", "apply", "construct"} {
		length := 1
		switch name {
		case "get", "has", "deleteProperty", "getOwnPropertyDescriptor", "setPrototypeOf":
			length = 2
		case "set", "defineProperty", "apply":
			length = 3
		case "construct":
			length = 2
		}
		if err := install(reflectObject, name, length, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			target, key := liveArgument(args, 0), liveArgument(args, 1)
			if name == "apply" {
				if !liveIsCallable(target) {
					return LiveValue{}, r.Coercion.typeError("Reflect.apply target is not callable")
				}
				list := liveArgument(args, 2)
				if list.Object == nil {
					return LiveValue{}, r.Coercion.typeError("Reflect.apply arguments must be an object")
				}
				return LiveApplyWithCoercion(target, key, list, r.ArgumentLimit, r.Coercion)
			}
			if name == "construct" {
				if !liveIsConstructor(target) {
					return LiveValue{}, r.Coercion.typeError("Reflect.construct target is not a constructor")
				}
				list := key
				values, err := liveArgumentValues(list, r.ArgumentLimit)
				if err != nil {
					return LiveValue{}, err
				}
				newTarget := target
				if len(args) > 2 {
					newTarget = args[2]
				}
				if !liveIsConstructor(newTarget) {
					return LiveValue{}, r.Coercion.typeError("Reflect.construct newTarget is not a constructor")
				}
				return liveConstruct(target, values, newTarget)
			}
			if target.Object == nil {
				return LiveValue{}, r.Coercion.typeError("Reflect target must be an object")
			}
			switch name {
			case "ownKeys":
				return r.objectKeys(target, "ownKeys")
			case "getPrototypeOf":
				return livePrototype(target.Object)
			case "setPrototypeOf":
				if key.Object == nil && (key.Symbol != nil || key.Primitive.Kind != KindNull) {
					return LiveValue{}, r.Coercion.typeError("prototype must be object or null")
				}
				ok, err := liveSetPrototype(target.Object, key)
				return LivePrimitive(Bool(ok)), err
			case "isExtensible":
				ok, err := liveExtensible(target.Object)
				return LivePrimitive(Bool(ok)), err
			case "preventExtensions":
				ok, err := livePreventExtensions(target.Object)
				return LivePrimitive(Bool(ok)), err
			case "defineProperty":
				ok, err := LiveDefineProperty(target, key, liveArgument(args, 2), r.Coercion)
				return LivePrimitive(Bool(ok)), err
			}
			key, err := r.Coercion.ToPropertyKey(key)
			if err != nil {
				return LiveValue{}, err
			}
			switch name {
			case "get":
				receiver := target
				if len(args) > 2 {
					receiver = args[2]
				}
				host, ok := target.Object.(LiveReceiverGetter)
				if !ok {
					return LiveValue{}, fmt.Errorf("Reflect.get lacks receiver host")
				}
				return host.GetWithReceiver(key, receiver)
			case "set":
				receiver := target
				if len(args) > 3 {
					receiver = args[3]
				}
				host, ok := target.Object.(LiveReceiverSetter)
				if !ok {
					return LiveValue{}, fmt.Errorf("Reflect.set lacks receiver host")
				}
				success, err := host.SetWithReceiver(key, liveArgument(args, 2), receiver)
				return LivePrimitive(Bool(success)), err
			case "has":
				ok, err := target.Object.Has(key)
				return LivePrimitive(Bool(ok)), err
			case "deleteProperty":
				host, ok := target.Object.(interface{ Delete(LiveValue) (bool, error) })
				if !ok {
					return LiveValue{}, fmt.Errorf("Reflect.deleteProperty lacks delete host")
				}
				success, err := host.Delete(key)
				return LivePrimitive(Bool(success)), err
			case "getOwnPropertyDescriptor":
				d, exists, err := liveOwnDescriptor(target.Object, key)
				if err != nil {
					return LiveValue{}, err
				}
				return r.propertyDescriptorValue(d, exists)
			}
			return LiveValue{}, fmt.Errorf("unknown Reflect builtin %s", name)
		}); err != nil {
			return err
		}
	}
	// Object.fromEntries, ES2026 20.1.2.7.
	//
	// It was absent from the list below although it has been a standard
	// intrinsic since ES2019. The live 904 program calls it: attributing the
	// VM's calls-on-an-undefined-target to the member chain the program walked
	// put `Object fromEntries` at the end of the chain at step 358,310,
	// immediately before the generator took an abrupt return.
	//
	// Implemented over the array-like index walk the realm already uses rather
	// than the full iterator protocol, because that is what the program hands
	// it and inventing iterator semantics here would be unverified. A
	// non-array-like argument therefore reports a clear error instead of
	// silently returning an empty object.
	if err := install(r.Object, "fromEntries", 1, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		source := liveArgument(args, 0)
		if liveNullish(source) {
			return LiveValue{}, r.Coercion.typeError("Object.fromEntries requires an iterable")
		}
		result, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return LiveValue{}, err
		}
		if source.Object == nil {
			return LiveValue{Object: result}, nil
		}
		length, err := source.Object.Get(LivePrimitive(String("length")))
		if err != nil {
			return LiveValue{}, err
		}
		if length.Object != nil || length.Primitive.Kind != KindNumber {
			return LiveValue{}, fmt.Errorf("Object.fromEntries over a non-array-like " +
				"requires verified iterator support in this realm")
		}
		count := int(length.Primitive.Num)
		for i := 0; i < count; i++ {
			entry, err := source.Object.Get(LivePrimitive(String(strconv.Itoa(i))))
			if err != nil {
				return LiveValue{}, err
			}
			if entry.Object == nil {
				return LiveValue{}, r.Coercion.typeError("Iterator value " +
					strconv.Itoa(i) + " is not an entry object")
			}
			key, err := entry.Object.Get(LivePrimitive(String("0")))
			if err != nil {
				return LiveValue{}, err
			}
			value, err := entry.Object.Get(LivePrimitive(String("1")))
			if err != nil {
				return LiveValue{}, err
			}
			// A property key goes through ToPropertyKey, so a numeric or
			// symbol key behaves as it does in a browser.
			propertyKey, err := r.Coercion.ToPropertyKey(key)
			if err != nil {
				return LiveValue{}, err
			}
			// An ordinary set, so a repeated key keeps the LAST value.
			if err = result.Set(propertyKey, value); err != nil {
				return LiveValue{}, err
			}
		}
		return LiveValue{Object: result}, nil
	}); err != nil {
		return err
	}
	for _, name := range []string{"create", "defineProperties", "getOwnPropertyDescriptor", "getOwnPropertyDescriptors", "getOwnPropertyNames", "getOwnPropertySymbols", "keys", "values", "entries", "getPrototypeOf", "setPrototypeOf", "isExtensible", "preventExtensions", "freeze", "seal", "isFrozen", "isSealed", "hasOwn", "is", "assign"} {
		length := 1
		switch name {
		case "create", "defineProperties", "getOwnPropertyDescriptor", "setPrototypeOf", "hasOwn", "is":
			length = 2
		case "assign":
			length = 2
		}
		if err := install(r.Object, name, length, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			value, key := liveArgument(args, 0), liveArgument(args, 1)
			switch name {
			case "is":
				same, err := liveSameValue(value, key)
				return LivePrimitive(Bool(same)), err
			case "freeze", "seal", "isFrozen", "isSealed":
				return r.integrity(value, name == "freeze" || name == "isFrozen", name == "isFrozen" || name == "isSealed")
			case "isExtensible":
				if value.Object == nil {
					return LivePrimitive(Bool(false)), nil
				}
				ok, err := liveExtensible(value.Object)
				return LivePrimitive(Bool(ok)), err
			case "preventExtensions":
				if value.Object == nil {
					return value, nil
				}
				ok, err := livePreventExtensions(value.Object)
				if err != nil {
					return LiveValue{}, err
				}
				if !ok {
					return LiveValue{}, r.Coercion.typeError("cannot prevent extensions")
				}
				return value, nil
			case "create":
				o, err := NewLiveOrdinaryObject(value, r.Coercion)
				if err != nil {
					return LiveValue{}, r.Coercion.typeError("prototype must be object or null")
				}
				result := LiveValue{Object: o}
				if liveDefined(key) {
					return r.defineProperties(result, key)
				}
				return result, nil
			case "setPrototypeOf":
				if liveNullish(value) {
					return LiveValue{}, r.Coercion.typeError("cannot set nullish prototype")
				}
				if key.Object == nil && (key.Symbol != nil || key.Primitive.Kind != KindNull) {
					return LiveValue{}, r.Coercion.typeError("prototype must be object or null")
				}
				if value.Object == nil {
					return value, nil
				}
				ok, err := liveSetPrototype(value.Object, key)
				if err != nil {
					return LiveValue{}, err
				}
				if !ok {
					return LiveValue{}, r.Coercion.typeError("cannot set prototype")
				}
				return value, nil
			case "defineProperties":
				if value.Object == nil {
					return LiveValue{}, r.Coercion.typeError("definition target must be object")
				}
				return r.defineProperties(value, key)
			case "keys", "values", "entries", "getOwnPropertyNames", "getOwnPropertySymbols":
				return r.objectKeys(value, name)
			}
			object, err := r.ToObject(value)
			if err != nil {
				return LiveValue{}, err
			}
			switch name {
			case "getPrototypeOf":
				return livePrototype(object.Object)
			case "hasOwn", "getOwnPropertyDescriptor":
				key, err = r.Coercion.ToPropertyKey(key)
				if err != nil {
					return LiveValue{}, err
				}
				d, exists, err := liveOwnDescriptor(object.Object, key)
				if err != nil {
					return LiveValue{}, err
				}
				if name == "hasOwn" {
					return LivePrimitive(Bool(exists)), nil
				}
				return r.propertyDescriptorValue(d, exists)
			case "getOwnPropertyDescriptors":
				keys, err := liveOwnKeys(object.Object)
				if err != nil {
					return LiveValue{}, err
				}
				result, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
				if err != nil {
					return LiveValue{}, err
				}
				for _, key := range keys {
					d, exists, err := liveOwnDescriptor(object.Object, key)
					if err != nil {
						return LiveValue{}, err
					}
					if !exists {
						continue
					}
					v, err := r.propertyDescriptorValue(d, true)
					if err != nil {
						return LiveValue{}, err
					}
					if _, err = result.DefineOwnProperty(key, LiveProperty{Value: v, Writable: true, Enumerable: true, Configurable: true}); err != nil {
						return LiveValue{}, err
					}
				}
				return LiveValue{Object: result}, nil
			case "assign":
				for _, source := range args[1:] {
					if liveNullish(source) {
						continue
					}
					source, err = r.ToObject(source)
					if err != nil {
						return LiveValue{}, err
					}
					keys, err := liveOwnKeys(source.Object)
					if err != nil {
						return LiveValue{}, err
					}
					for _, key := range keys {
						d, exists, err := liveOwnDescriptor(source.Object, key)
						if err != nil {
							return LiveValue{}, err
						}
						if !exists || !d.Enumerable {
							continue
						}
						v, err := source.Object.Get(key)
						if err != nil {
							return LiveValue{}, err
						}
						if err = r.strictSet(object.Object, key, v); err != nil {
							return LiveValue{}, err
						}
					}
				}
				return object, nil
			}
			return LiveValue{}, fmt.Errorf("unknown Object builtin %s", name)
		}); err != nil {
			return err
		}
	}
	return nil
}
