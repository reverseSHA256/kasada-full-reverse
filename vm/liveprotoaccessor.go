package vm

// Object.prototype.__proto__. The 904 program walks prototypes with __proto__
// and then inspects the native getters it finds there with
// Object.getOwnPropertyDescriptor, so a realm without the accessor returns
// undefined and the walk collapses. Behaviour, descriptor shape and error
// wording were recorded by running the ORIGINAL engines over a fixed case
// matrix (vm/testdata/liveprotoaccessor-original.json); Node is the
// baseline.
//
// Observed: an accessor pair, non-enumerable and configurable, whose getter is
// named "get __proto__" with length 0 and whose setter is named "set __proto__"
// with length 1. The getter boxes a primitive receiver and throws
// "Cannot convert undefined or null to object" for a nullish one. The setter
// ignores a non-object, non-null value and a primitive receiver, throws
// "Cyclic __proto__ value" for a cycle and "#<Object> is not extensible" for a
// sealed target.
func (r *LiveCoreRealm) installProtoAccessor() error {
	getter, err := r.NativeFunction("get __proto__", 0, false, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
		object, err := r.ToObject(this)
		if err != nil {
			return LiveValue{}, err
		}
		return livePrototype(object.Object)
	})
	if err != nil {
		return err
	}
	setter, err := r.NativeFunction("set __proto__", 1, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
		if liveNullish(this) {
			return LiveValue{}, r.Coercion.typeError("Cannot convert undefined or null to object")
		}
		value := liveArgument(args, 0)
		if value.Object == nil && (value.Symbol != nil || value.Primitive.Kind != KindNull) {
			return LivePrimitive(Undefined()), nil
		}
		if this.Object == nil {
			return LivePrimitive(Undefined()), nil
		}
		extensible, err := liveExtensible(this.Object)
		if err != nil {
			return LiveValue{}, err
		}
		if !extensible {
			// Checked before the mutation so a sealed target and a cycle stay
			// distinguishable: SetPrototypeOf reports both as false.
			return LiveValue{}, r.Coercion.typeError("#<Object> is not extensible")
		}
		ok, err := liveSetPrototype(this.Object, value)
		if err != nil {
			return LiveValue{}, err
		}
		if !ok {
			return LiveValue{}, r.Coercion.typeError("Cyclic __proto__ value")
		}
		return LivePrimitive(Undefined()), nil
	})
	if err != nil {
		return err
	}
	_, err = r.ObjectPrototype.DefineOwnProperty(LivePrimitive(String("__proto__")), LiveProperty{
		Accessor: true, Getter: LiveValue{Object: getter}, Setter: LiveValue{Object: setter}, Configurable: true,
	})
	return err
}
