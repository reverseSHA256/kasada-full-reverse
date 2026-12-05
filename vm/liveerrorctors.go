package vm

// The NativeError constructors, and AggregateError.
//
// Reversed need, not completeness. This realm already created error OBJECTS
// with the right prototypes — livecore.go builds TypeErrorPrototype,
// RangeErrorPrototype, SyntaxErrorPrototype and URIErrorPrototype, and
// r.exception hangs thrown errors off them — but there was no GLOBAL
// constructor for any of them. The 904 fixture then filled those names with
// existence-only stubs that THROW when invoked
// (cmd/kasada/live904globalsinstall.go), each carrying a fresh
// ordinary object as its `prototype`.
//
// The consequence is the reason this file exists: `e instanceof TypeError` was
// FALSE for a TypeError this realm itself threw, because the global's
// `prototype` was not the prototype the error was built with. `instanceof`
// steers CONTROL FLOW, so a collector that branches on it — an entirely
// ordinary shape for a feature probe — took the wrong branch, and no amount of
// DOM or navigator work could mask it.
//
// Lengths and descriptor flags are the MEASURED ones from real Chrome 155
// (cmd/kasada/live904globalsdata.go): length 1 for the six
// NativeErrors, 2 for AggregateError, and every global writable,
// non-enumerable and configurable — which is what r.define already does.
//
// AggregateError is included because it is not only a brand: CLAUDE.md records
// Promise.any's all-rejected path as an explicit unimplemented boundary
// "because this realm has no AggregateError". Now it has one.
//
// SuppressedError is deliberately NOT implemented. It is ES2026 and belongs to
// the DisposableStack protocol, which this realm does not have, so a
// constructor for it would be invented behaviour rather than a reversed one.
// It stays an existence-only stub, visibly.
import "errors"

// errNativeErrorBeforeError guards the install order: these constructors
// cannot be built before Error exists.
var errNativeErrorBeforeError = errors.New("NativeError constructors require Error and Error.prototype")

// liveNativeErrorNames are the six NativeErrors, in the order the realm's own
// prototypes were created where they exist.
var liveNativeErrorNames = []string{"TypeError", "RangeError", "SyntaxError", "URIError", "ReferenceError", "EvalError"}

// installErrorConstructors defines the NativeError globals. It runs after
// installError, because every one of them inherits from Error and from
// Error.prototype.
func (r *LiveCoreRealm) installErrorConstructors() error {
	if r.Error == nil || r.ErrorPrototype == nil {
		return errNativeErrorBeforeError
	}
	for _, name := range liveNativeErrorNames {
		prototype, err := r.nativeErrorPrototype(name)
		if err != nil {
			return err
		}
		if _, err = r.defineNativeError(name, 1, prototype, nil); err != nil {
			return err
		}
	}
	// AggregateError's own prototype is created here; livecore.go never made
	// one, because nothing in the realm threw an AggregateError.
	aggregatePrototype, err := r.nativeErrorPrototype("AggregateError")
	if err != nil {
		return err
	}
	r.AggregateErrorPrototype = aggregatePrototype
	// (errors, message): the errors list becomes an own `errors` property,
	// which is how Promise.any reports which rejections it collected.
	_, err = r.defineNativeError("AggregateError", 2, aggregatePrototype,
		func(instance *LiveErrorObject, args []LiveValue) error {
			list, err := r.iterableToArray(liveArgument(args, 0))
			if err != nil {
				return err
			}
			return r.define(instance, "errors", list)
		})
	return err
}

// nativeErrorPrototype returns the realm's existing prototype for a name, or
// creates one inheriting Error.prototype. Reusing the EXISTING object is the
// whole point for TypeError and friends: r.exception builds thrown errors with
// it, so only that identity makes instanceof answer true.
func (r *LiveCoreRealm) nativeErrorPrototype(name string) (*LiveOrdinaryObject, error) {
	switch name {
	case "TypeError":
		return r.TypeErrorPrototype, nil
	case "RangeError":
		return r.RangeErrorPrototype, nil
	case "SyntaxError":
		return r.SyntaxErrorPrototype, nil
	case "URIError":
		return r.URIErrorPrototype, nil
	}
	prototype, err := NewLiveOrdinaryObject(LiveValue{Object: r.ErrorPrototype}, r.Coercion)
	if err != nil {
		return nil, err
	}
	if err = r.define(prototype, "name", LivePrimitive(String(name))); err != nil {
		return nil, err
	}
	if err = r.define(prototype, "message", LivePrimitive(String(""))); err != nil {
		return nil, err
	}
	switch name {
	case "ReferenceError":
		r.ReferenceErrorPrototype = prototype
	case "EvalError":
		r.EvalErrorPrototype = prototype
	}
	return prototype, nil
}

// defineNativeError builds one constructor: callable and constructible with
// the same behaviour (as the spec requires for NativeError), a `message` own
// property only when the argument is defined, the realm's header-only stack,
// and `cause` from an options object.
func (r *LiveCoreRealm) defineNativeError(name string, length float64, prototype *LiveOrdinaryObject,
	extra func(*LiveErrorObject, []LiveValue) error) (*LiveFunction, error) {
	build := func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		o, err := NewLiveOrdinaryObject(LiveValue{Object: prototype}, r.Coercion)
		if err != nil {
			return LiveValue{}, err
		}
		instance := &LiveErrorObject{o}
		o.identity = instance
		if err = r.installErrorStack(o); err != nil {
			return LiveValue{}, err
		}
		// AggregateError takes the errors list FIRST, so its message is the
		// second argument; every NativeError takes the message first.
		messageIndex, optionsIndex := 0, 1
		if extra != nil {
			messageIndex, optionsIndex = 1, 2
		}
		if message := liveArgument(args, messageIndex); liveDefined(message) {
			text, err := r.Coercion.ToString(message)
			if err != nil {
				return LiveValue{}, err
			}
			if err = r.define(instance, "message", LivePrimitive(String(text))); err != nil {
				return LiveValue{}, err
			}
		}
		if options := liveArgument(args, optionsIndex); options.Object != nil {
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
				if err = r.define(instance, "cause", cause); err != nil {
					return LiveValue{}, err
				}
			}
		}
		if extra != nil {
			if err = extra(instance, args); err != nil {
				return LiveValue{}, err
			}
		}
		return LiveValue{Object: instance}, nil
	}
	constructor, err := r.NativeFunction(name, length, true, build)
	if err != nil {
		return nil, err
	}
	constructor.construct = func(args []LiveValue) (LiveValue, error) {
		return build(LivePrimitive(Undefined()), args)
	}
	// Object.getPrototypeOf(TypeError) === Error in every engine, and a
	// collector that walks the constructor chain reads exactly this.
	if _, err = constructor.SetPrototypeOf(LiveValue{Object: r.Error}); err != nil {
		return nil, err
	}
	if _, err = constructor.DefineOwnProperty(LivePrimitive(String("prototype")),
		LiveProperty{Value: LiveValue{Object: prototype}}); err != nil {
		return nil, err
	}
	if err = r.define(prototype, "constructor", LiveValue{Object: constructor}); err != nil {
		return nil, err
	}
	if err = r.define(r.Global, name, LiveValue{Object: constructor}); err != nil {
		return nil, err
	}
	return constructor, nil
}

// iterableToArray collects an iterable into a realm array, for
// AggregateError's errors list. An array source is copied directly; anything
// else is walked through its iterator, which is what the spec requires and
// what Promise.any hands in.
func (r *LiveCoreRealm) iterableToArray(source LiveValue) (LiveValue, error) {
	if source.Object == nil {
		return r.newArray(nil)
	}
	// The same walk Promise.all and Promise.any use, so AggregateError's list
	// is built exactly as the combinator that constructs it built its own.
	values, err := r.iterateForCombinator(source)
	if err != nil {
		return LiveValue{}, err
	}
	return r.newArray(values)
}
