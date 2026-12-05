package vm

// Object.prototype's legacy and reflection methods, and V8's own-name order.
// Seven of V8's twelve names were missing; the live program walks prototype
// chains and joins every name it meets into /tl rows (decrypted real Chrome
// body rows 8 and 207, remaining.md §11.71). Semantics are ES2026 20.1.3 and
// B.2.2; the name order and lengths are V8's, checked against Node in
// testdata/liveobjectproto-original.json.

var liveV8ObjectPrototypeOrder = []string{"constructor", "__defineGetter__",
	"__defineSetter__", "hasOwnProperty", "__lookupGetter__", "__lookupSetter__",
	"isPrototypeOf", "propertyIsEnumerable", "toString", "valueOf", "__proto__",
	"toLocaleString"}

func (r *LiveCoreRealm) installObjectPrototypeExtras() error {
	ownOf := func(v LiveValue) (LiveOwnPropertyObject, bool) {
		o, ok := v.Object.(LiveOwnPropertyObject)
		return o, ok
	}
	protoOf := func(v LiveValue) LiveValue {
		if p, ok := v.Object.(LivePrototypeObject); ok {
			next, err := p.GetPrototypeOf()
			if err == nil {
				return next
			}
		}
		return LivePrimitive(Null())
	}
	define := func(accessorSetter bool) func(LiveValue, []LiveValue) (LiveValue, error) {
		return func(this LiveValue, args []LiveValue) (LiveValue, error) {
			object, err := r.ToObject(this)
			if err != nil {
				return LiveValue{}, err
			}
			fn := liveArgument(args, 1)
			if !liveIsCallable(fn) {
				return LiveValue{}, r.Coercion.typeError("Object.prototype.__defineGetter__: Expecting function")
			}
			key, err := r.Coercion.ToPropertyKey(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			owner, ok := ownOf(object)
			if !ok {
				return LiveValue{}, r.Coercion.typeError("Cannot define property on this object")
			}
			property := LiveProperty{Accessor: true, Enumerable: true, Configurable: true}
			if existing, has, err := owner.OwnProperty(key); err == nil && has && existing.Accessor {
				property.Getter, property.Setter = existing.Getter, existing.Setter
			}
			if accessorSetter {
				property.Setter = fn
			} else {
				property.Getter = fn
			}
			defined, err := owner.DefineOwnProperty(key, property)
			if err != nil {
				return LiveValue{}, err
			}
			if !defined {
				return LiveValue{}, r.Coercion.typeError("Cannot redefine property")
			}
			return LivePrimitive(Undefined()), nil
		}
	}
	lookup := func(setter bool) func(LiveValue, []LiveValue) (LiveValue, error) {
		return func(this LiveValue, args []LiveValue) (LiveValue, error) {
			object, err := r.ToObject(this)
			if err != nil {
				return LiveValue{}, err
			}
			key, err := r.Coercion.ToPropertyKey(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			for current := object; current.Object != nil; current = protoOf(current) {
				owner, ok := ownOf(current)
				if !ok {
					break
				}
				property, has, err := owner.OwnProperty(key)
				if err != nil {
					return LiveValue{}, err
				}
				if has {
					if !property.Accessor {
						break
					}
					if setter {
						return liveOrUndefined(property.Setter), nil
					}
					return liveOrUndefined(property.Getter), nil
				}
			}
			return LivePrimitive(Undefined()), nil
		}
	}
	methods := []struct {
		name   string
		length float64
		body   func(LiveValue, []LiveValue) (LiveValue, error)
	}{
		{"__defineGetter__", 2, define(false)},
		{"__defineSetter__", 2, define(true)},
		{"__lookupGetter__", 1, lookup(false)},
		{"__lookupSetter__", 1, lookup(true)},
		{"isPrototypeOf", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			v := liveArgument(args, 0)
			if v.Object == nil {
				return LivePrimitive(Bool(false)), nil
			}
			object, err := r.ToObject(this)
			if err != nil {
				return LiveValue{}, err
			}
			for current := protoOf(v); current.Object != nil; current = protoOf(current) {
				if current.Object == object.Object {
					return LivePrimitive(Bool(true)), nil
				}
			}
			return LivePrimitive(Bool(false)), nil
		}},
		{"propertyIsEnumerable", 1, func(this LiveValue, args []LiveValue) (LiveValue, error) {
			key, err := r.Coercion.ToPropertyKey(liveArgument(args, 0))
			if err != nil {
				return LiveValue{}, err
			}
			object, err := r.ToObject(this)
			if err != nil {
				return LiveValue{}, err
			}
			owner, ok := ownOf(object)
			if !ok {
				return LivePrimitive(Bool(false)), nil
			}
			property, has, err := owner.OwnProperty(key)
			if err != nil {
				return LiveValue{}, err
			}
			return LivePrimitive(Bool(has && property.Enumerable)), nil
		}},
		{"toLocaleString", 0, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
			method, err := r.GetProperty(this, LivePrimitive(String("toString")))
			if err != nil {
				return LiveValue{}, err
			}
			if !liveIsCallable(method) {
				return LiveValue{}, r.Coercion.typeError("toString is not a function")
			}
			return liveInvoke(method, this, nil)
		}},
	}
	for _, m := range methods {
		if has, _ := r.ObjectPrototype.Has(LivePrimitive(String(m.name))); has {
			continue
		}
		f, err := r.NativeFunction(m.name, m.length, false, m.body)
		if err != nil {
			return err
		}
		if err = r.define(r.ObjectPrototype, m.name, LiveValue{Object: f}); err != nil {
			return err
		}
	}
	// Re-insert every name in V8's order, keeping each descriptor.
	saved := map[string]LiveProperty{}
	for _, name := range liveV8ObjectPrototypeOrder {
		key := LivePrimitive(String(name))
		property, has, err := r.ObjectPrototype.OwnProperty(key)
		if err != nil {
			return err
		}
		if has {
			saved[name] = property
			if _, err = r.ObjectPrototype.Delete(key); err != nil {
				return err
			}
		}
	}
	for _, name := range liveV8ObjectPrototypeOrder {
		if property, ok := saved[name]; ok {
			if _, err := r.ObjectPrototype.DefineOwnProperty(LivePrimitive(String(name)), property); err != nil {
				return err
			}
		}
	}
	return nil
}

func liveOrUndefined(v LiveValue) LiveValue {
	if v.Object == nil && v.Symbol == nil && v.Primitive.Kind == KindUndefined {
		return LivePrimitive(Undefined())
	}
	if v.Object == nil && v.Symbol == nil && v.Primitive == (Value{}) {
		return LivePrimitive(Undefined())
	}
	return v
}
