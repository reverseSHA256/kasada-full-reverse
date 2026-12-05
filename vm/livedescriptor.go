package vm

import "fmt"

// LivePropertyUpdate retains field presence. Omitting value/get/set is distinct
// from explicitly providing undefined. Exotic targets can consume the partial
// descriptor directly; completing it before a Proxy trap would lose semantics.
type LivePropertyUpdate struct {
	Property                                                                    LiveProperty
	HasValue, HasGetter, HasSetter, HasWritable, HasEnumerable, HasConfigurable bool
}

type LivePartialPropertyObject interface {
	DefinePropertyDescriptor(key LiveValue, descriptor LivePropertyUpdate) (bool, error)
}

// LiveToPropertyDescriptor follows the observed Node field order and performs
// Has then Get separately, preserving inherited values, callbacks and throws.
// Other reference-runtime schedules are retained as separate research profiles.
func LiveToPropertyDescriptor(attributes LiveValue, coercion LiveCoercion) (LivePropertyUpdate, error) {
	update := LivePropertyUpdate{}
	if attributes.Object == nil {
		return update, coercion.typeError("property descriptor must be an object")
	}
	for _, name := range []string{"enumerable", "configurable", "value", "writable", "get", "set"} {
		key := LivePrimitive(String(name))
		present, err := attributes.Object.Has(key)
		if err != nil {
			return update, err
		}
		if !present {
			continue
		}
		value, err := attributes.Object.Get(key)
		if err != nil {
			return update, err
		}
		switch name {
		case "enumerable":
			update.HasEnumerable = true
			update.Property.Enumerable = liveTruthy(value)
		case "configurable":
			update.HasConfigurable = true
			update.Property.Configurable = liveTruthy(value)
		case "value":
			update.HasValue = true
			update.Property.Value = value
		case "writable":
			update.HasWritable = true
			update.Property.Writable = liveTruthy(value)
		case "get", "set":
			if liveDefined(value) && !liveIsCallable(value) {
				return update, coercion.typeError("descriptor accessor must be callable or undefined")
			}
			if name == "get" {
				update.HasGetter = true
				update.Property.Getter = value
			} else {
				update.HasSetter = true
				update.Property.Setter = value
			}
		}
	}
	update.Property.Accessor = update.HasGetter || update.HasSetter
	if update.Property.Accessor && (update.HasValue || update.HasWritable) {
		return update, coercion.typeError("descriptor cannot mix data and accessors")
	}
	return update, nil
}

func liveApplyPropertyUpdate(target LiveOwnPropertyObject, key LiveValue, update LivePropertyUpdate) (bool, error) {
	current, exists, err := target.OwnProperty(key)
	if err != nil {
		return false, err
	}
	accessor := update.HasGetter || update.HasSetter
	data := update.HasValue || update.HasWritable
	if !exists {
		current = LiveProperty{Accessor: accessor}
	} else if accessor && !current.Accessor || data && current.Accessor {
		current = LiveProperty{Accessor: accessor, Enumerable: current.Enumerable, Configurable: current.Configurable}
	}
	if update.HasEnumerable {
		current.Enumerable = update.Property.Enumerable
	}
	if update.HasConfigurable {
		current.Configurable = update.Property.Configurable
	}
	if update.HasValue {
		current.Value = update.Property.Value
	}
	if update.HasWritable {
		current.Writable = update.Property.Writable
	}
	if update.HasGetter {
		current.Getter = update.Property.Getter
	}
	if update.HasSetter {
		current.Setter = update.Property.Setter
	}
	return target.DefineOwnProperty(key, current)
}

// LiveDefineProperty is the common Reflect/Object definition algorithm up to
// the final failure policy. It returns false for a rejected valid descriptor.
func LiveDefineProperty(target, key, attributes LiveValue, coercion LiveCoercion) (bool, error) {
	if target.Object == nil {
		return false, coercion.typeError("property definition target must be an object")
	}
	key, err := coercion.ToPropertyKey(key)
	if err != nil {
		return false, err
	}
	update, err := LiveToPropertyDescriptor(attributes, coercion)
	if err != nil {
		return false, err
	}
	return liveDefinePropertyUpdate(target.Object, key, update)
}

func liveDefinePropertyUpdate(target LiveObject, key LiveValue, update LivePropertyUpdate) (bool, error) {
	if exotic, ok := target.(LivePartialPropertyObject); ok {
		return exotic.DefinePropertyDescriptor(key, update)
	}
	object, ok := target.(LiveOwnPropertyObject)
	if !ok {
		return false, fmt.Errorf("target requires property descriptor host")
	}
	return liveApplyPropertyUpdate(object, key, update)
}

func LiveObjectDefineProperty(target, key, attributes LiveValue, coercion LiveCoercion) (LiveValue, error) {
	success, err := LiveDefineProperty(target, key, attributes, coercion)
	if err != nil {
		return LiveValue{}, err
	}
	if !success {
		return LiveValue{}, coercion.typeError("cannot define property")
	}
	return target, nil
}
