package vm

// installError provides the ordinary Error construction and string conversion
// needed by the source-bound module. Node stack capture/formatting and generic
// newTarget construction are separate, unimplemented host boundaries.
func (r *LiveCoreRealm) installError() error {
	var err error
	r.Error, err = r.NativeFunction("Error", 1, true, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ErrorPrototype}, r.Coercion)
		if err != nil {
			return LiveValue{}, err
		}
		value := &LiveErrorObject{o}
		o.identity = value
		if err = r.installErrorStack(o); err != nil {
			return LiveValue{}, err
		}
		message := liveArgument(args, 0)
		if liveDefined(message) {
			text, err := r.Coercion.ToString(message)
			if err != nil {
				return LiveValue{}, err
			}
			if err = r.define(value, "message", LivePrimitive(String(text))); err != nil {
				return LiveValue{}, err
			}
		}
		options := liveArgument(args, 1)
		if options.Object != nil {
			key := LivePrimitive(String("cause"))
			has, err := options.Object.Has(key)
			if err != nil {
				return LiveValue{}, err
			}
			if has {
				cause, err := options.Object.Get(key)
				if err != nil {
					return LiveValue{}, err
				}
				if err = r.define(value, "cause", cause); err != nil {
					return LiveValue{}, err
				}
			}
		}
		return LiveValue{Object: value}, nil
	})
	if err != nil {
		return err
	}
	r.Error.construct = func(args []LiveValue) (LiveValue, error) {
		return r.Error.Call(LivePrimitive(Undefined()), args)
	}
	if _, err = r.Error.DefineOwnProperty(LivePrimitive(String("prototype")), LiveProperty{Value: LiveValue{Object: r.ErrorPrototype}}); err != nil {
		return err
	}
	if err = r.define(r.ErrorPrototype, "constructor", LiveValue{Object: r.Error}); err != nil {
		return err
	}
	if err = r.define(r.Global, "Error", LiveValue{Object: r.Error}); err != nil {
		return err
	}
	toString, err := r.NativeFunction("toString", 0, false, func(receiver LiveValue, _ []LiveValue) (LiveValue, error) {
		if receiver.Object == nil {
			return LiveValue{}, r.Coercion.typeError("Error.prototype.toString receiver is not an object")
		}
		name, err := receiver.Object.Get(LivePrimitive(String("name")))
		if err != nil {
			return LiveValue{}, err
		}
		nameText := "Error"
		if liveDefined(name) {
			nameText, err = r.Coercion.ToString(name)
			if err != nil {
				return LiveValue{}, err
			}
		}
		message, err := receiver.Object.Get(LivePrimitive(String("message")))
		if err != nil {
			return LiveValue{}, err
		}
		messageText := ""
		if liveDefined(message) {
			messageText, err = r.Coercion.ToString(message)
			if err != nil {
				return LiveValue{}, err
			}
		}
		if nameText == "" {
			return LivePrimitive(String(messageText)), nil
		}
		if messageText == "" {
			return LivePrimitive(String(nameText)), nil
		}
		return LivePrimitive(String(nameText + ": " + messageText)), nil
	})
	if err != nil {
		return err
	}
	return r.define(r.ErrorPrototype, "toString", LiveValue{Object: toString})
}
