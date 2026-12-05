package vm

import "fmt"

// LiveFunctionContext contains realm identities, not mutable global lookups.
// Primitive receiver boxing is supplied by the realm; absent boxing support
// fails explicitly. Ordinary Go function objects never execute JavaScript.
type LiveFunctionContext struct {
	Global, ObjectPrototype, FunctionPrototype LiveValue
	Coercion                                   LiveCoercion
	Box                                        func(LiveValue) (LiveValue, error)
}

type LiveFunctionOptions struct {
	Name                        string
	Length                      float64
	Strict, Native, Constructor bool
	Source                      string
}

// LiveFunction implements the observed ordinary Node function shape and native
// call/construct boundaries. Legacy caller/arguments introspection while active
// remains unsupported rather than returning fabricated null values.
type LiveFunction struct {
	*LiveOrdinaryObject
	context   LiveFunctionContext
	options   LiveFunctionOptions
	body      func(LiveValue, []LiveValue) (LiveValue, error)
	construct func([]LiveValue) (LiveValue, error)
	active    int
}

func NewLiveFunction(context LiveFunctionContext, options LiveFunctionOptions, body func(LiveValue, []LiveValue) (LiveValue, error)) (*LiveFunction, error) {
	if body == nil {
		return nil, fmt.Errorf("function body is missing")
	}
	object, err := NewLiveOrdinaryObject(context.FunctionPrototype, context.Coercion)
	if err != nil {
		return nil, err
	}
	function := &LiveFunction{LiveOrdinaryObject: object, context: context, options: options, body: body}
	object.identity = function
	define := func(key string, property LiveProperty) error {
		ok, err := object.DefineOwnProperty(LivePrimitive(String(key)), property)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("initial function property definition failed")
		}
		return nil
	}
	if err = define("length", LiveProperty{Value: LivePrimitive(Number(options.Length)), Configurable: true}); err != nil {
		return nil, err
	}
	if err = define("name", LiveProperty{Value: LivePrimitive(String(options.Name)), Configurable: true}); err != nil {
		return nil, err
	}
	if !options.Strict && !options.Native {
		for _, key := range []string{"arguments", "caller"} {
			if err = define(key, LiveProperty{Value: LivePrimitive(Null())}); err != nil {
				return nil, err
			}
		}
	}
	if options.Constructor && !options.Native {
		prototype, err := NewLiveOrdinaryObject(context.ObjectPrototype, context.Coercion)
		if err != nil {
			return nil, err
		}
		if _, err = prototype.DefineOwnProperty(LivePrimitive(String("constructor")), LiveProperty{Value: LiveValue{Object: function}, Writable: true, Configurable: true}); err != nil {
			return nil, err
		}
		if err = define("prototype", LiveProperty{Value: LiveValue{Object: prototype}, Writable: true}); err != nil {
			return nil, err
		}
	}
	return function, nil
}

func (f *LiveFunction) IsCallable() bool       { return true }
func (f *LiveFunction) IsConstructor() bool    { return f.options.Constructor }
func (f *LiveFunction) FunctionSource() string { return f.options.Source }

// SetFunctionSource records the source text Function.prototype.toString
// returns, for functions whose text is a known slice of the original program.
func (f *LiveFunction) SetFunctionSource(source string) { f.options.Source = source }

func (f *LiveFunction) activeLegacy(key LiveValue) error {
	if f.active > 0 && !f.options.Strict && !f.options.Native && key.Symbol == nil && (key.Primitive.Str == "arguments" || key.Primitive.Str == "caller") {
		return fmt.Errorf("active legacy function introspection requires the realm caller/arguments model")
	}
	return nil
}

func (f *LiveFunction) OwnProperty(key LiveValue) (LiveProperty, bool, error) {
	if err := f.activeLegacy(key); err != nil {
		return LiveProperty{}, false, err
	}
	return f.LiveOrdinaryObject.OwnProperty(key)
}
func (f *LiveFunction) Get(key LiveValue) (LiveValue, error) {
	key, err := f.Coercion.ToPropertyKey(key)
	if err != nil {
		return LiveValue{}, err
	}
	return f.GetWithReceiver(key, LiveValue{Object: f.identity})
}
func (f *LiveFunction) GetWithReceiver(key, receiver LiveValue) (LiveValue, error) {
	if err := f.activeLegacy(key); err != nil {
		return LiveValue{}, err
	}
	return f.LiveOrdinaryObject.GetWithReceiver(key, receiver)
}

func (f *LiveFunction) Call(receiver LiveValue, args []LiveValue) (LiveValue, error) {
	if !f.options.Strict {
		if liveNullish(receiver) {
			if f.context.Global.Object == nil {
				return LiveValue{}, fmt.Errorf("non-strict function requires global object identity")
			}
			receiver = f.context.Global
		} else if receiver.Object == nil {
			if f.context.Box == nil {
				return LiveValue{}, fmt.Errorf("non-strict function primitive receiver requires realm boxing")
			}
			var err error
			receiver, err = f.context.Box(receiver)
			if err != nil {
				return LiveValue{}, err
			}
			if receiver.Object == nil {
				return LiveValue{}, fmt.Errorf("realm boxing returned a primitive")
			}
		}
	}
	f.active++
	defer func() { f.active-- }()
	return f.body(receiver, append([]LiveValue(nil), args...))
}

func (f *LiveFunction) Construct(args []LiveValue) (LiveValue, error) {
	return f.ConstructWithNewTarget(args, LiveValue{Object: f})
}

func (f *LiveFunction) ConstructWithNewTarget(args []LiveValue, newTarget LiveValue) (LiveValue, error) {
	if !f.options.Constructor {
		return LiveValue{}, f.Coercion.typeError("function is not a constructor")
	}
	if f.construct != nil {
		if newTarget.Object == f {
			return f.construct(append([]LiveValue(nil), args...))
		}
		// Built-in constructors still apply GetPrototypeFromConstructor when
		// Reflect.construct supplies another newTarget. The observable prototype
		// read is especially important when newTarget is a Proxy.
		if newTarget.Object == nil {
			return LiveValue{}, f.Coercion.typeError("newTarget is not a constructor")
		}
		prototype, getErr := newTarget.Object.Get(LivePrimitive(String("prototype")))
		if getErr != nil {
			return LiveValue{}, getErr
		}
		if prototype.Object == nil {
			prototype = f.context.ObjectPrototype
		}
		result, err := f.construct(append([]LiveValue(nil), args...))
		if err != nil {
			return LiveValue{}, err
		}
		if result.Object != nil {
			if _, setErr := liveSetPrototype(result.Object, prototype); setErr != nil {
				return LiveValue{}, setErr
			}
		}
		return result, nil
	}
	if newTarget.Object == nil {
		return LiveValue{}, f.Coercion.typeError("newTarget is not a constructor")
	}
	prototype, err := newTarget.Object.Get(LivePrimitive(String("prototype")))
	if err != nil {
		return LiveValue{}, err
	}
	if prototype.Object == nil {
		prototype = f.context.ObjectPrototype
	}
	instance, err := NewLiveOrdinaryObject(prototype, f.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	result, err := f.Call(LiveValue{Object: instance}, args)
	if err != nil {
		return LiveValue{}, err
	}
	if result.Object != nil {
		return result, nil
	}
	return LiveValue{Object: instance}, nil
}

type LiveConstructorStatus interface{ IsConstructor() bool }

func liveIsConstructor(value LiveValue) bool {
	if status, ok := value.Object.(LiveConstructorStatus); ok {
		return status.IsConstructor()
	}
	_, ok := value.Object.(LiveConstructable)
	return ok
}
