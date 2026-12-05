package vm

import (
	"fmt"
	"math"
	"strconv"
	"time"
)

// LiveCoreRealm installs the concrete ordinary intrinsic boundaries verified
// against original handlers. It is deliberately incomplete: browser APIs and
// unimplemented standard builtins are not synthesized from captured values.
type LiveCoreRealm struct {
	Global, ObjectPrototype                                                              *LiveOrdinaryObject
	FunctionPrototype                                                                    *LiveFunction
	ArrayPrototype                                                                       *LiveArray
	BooleanPrototype, NumberPrototype, StringPrototype                                   *LiveBox
	SymbolPrototype                                                                      *LiveOrdinaryObject
	Boolean, Number, String                                                              *LiveFunction
	Math                                                                                 *LiveOrdinaryObject
	JSON                                                                                 *LiveOrdinaryObject
	RegExpPrototype                                                                      *LiveOrdinaryObject
	RegExp                                                                               *LiveFunction
	Date                                                                                 *LiveFunction
	ArrayBuffer, Uint8Array, TextEncoder, Uint8ClampedArray                              *LiveFunction
	ArrayBufferPrototype, TypedArrayPrototype, Uint8ArrayPrototype, TextEncoderPrototype *LiveOrdinaryObject
	// The NativeError prototypes that livecore.go does not create itself; see
	// liveerrorctors.go.
	ReferenceErrorPrototype, EvalErrorPrototype, AggregateErrorPrototype *LiveOrdinaryObject
	// Uint8ClampedArrayPrototype is the second typed-array prototype; see
	// liveuint8clamped.go for why the type exists.
	Uint8ClampedArrayPrototype *LiveOrdinaryObject
	// NodeTextEncoderProfile selects the separately observed Node host API;
	// default TextEncoder follows WebIDL conversion, not Node's string gate.
	NodeTextEncoderProfile                    bool
	IteratorPrototype, ArrayIteratorPrototype *LiveOrdinaryObject
	Object, Function, Array                   *LiveFunction
	Promise                                   *LiveFunction
	PromisePrototype                          *LiveOrdinaryObject
	// NullishAccessHook, when set, is called every time a property access on
	// undefined or null raises the V8 TypeError, with the key, the base's kind
	// ("undefined" or "null") and whether the access was a write. It exists
	// because the program CATCHES those throws and records the message as a
	// fingerprint row, so the only evidence of a missing host receiver is a
	// message naming the key and never the expression; not every such throw
	// reaches the kernel step recorder either. Research code installs it for
	// attribution. It cannot change the result.
	NullishAccessHook func(key, baseKind string, set bool)
	// PromiseJobs holds queued promise jobs; nothing drains it implicitly.
	PromiseJobs []LivePromiseJob
	// jobHost, when set, is the realm whose PromiseJobs queue this realm's
	// promise jobs are enqueued onto. A V8 isolate has ONE microtask queue
	// shared across all its realms/contexts, and a same-origin iframe shares
	// its page's event loop, so the second (iframe) realm routes its jobs to
	// the page realm's queue rather than keeping a private one the run never
	// drains. nil (the default) keeps jobs on this realm, the single-realm
	// production path. See SetJobHost.
	jobHost *LiveCoreRealm
	// ObservePromise, when set, reports promise-queue events: job enqueues,
	// settles, pending then-registrations and job runs. It is a research hook
	// for localising a scheduling difference against the original engine; nil
	// is the default and changes nothing.
	ObservePromise func(event string)
	// ObserveWrite, when set, reports every string-keyed property write with
	// the RECEIVING OBJECT and the value written. The receiver matters: keys
	// like "a", "b" and "e" are ordinary property names any object may carry,
	// so observing by key alone cannot tell a fingerprint-envelope field from
	// an unrelated object's property. The step log records non-primitive operands as the
	// literal "object", so it cannot show what lands in the 19-key fingerprint
	// envelope; this can. Research only: nil by default, records only, and it
	// changes no value the program can see. Setting it installs a process-wide
	// observer, because the write path is on the object rather than the realm.
	ObserveWrite func(target LiveObject, key string, value LiveValue)
	errorStack   *liveErrorStack
	// StackFrames, when set, returns V8 "at ..." frame texts (innermost first)
	// for an error created now; top names the throwing builtin, if any.
	StackFrames func(top string) []string
	// DynamicFrame, when set, names the frame of a running Function(...) body.
	DynamicFrame func(body string) string
	// NativeFrames are frames of running Function(...) bodies, innermost last.
	NativeFrames                                                                     []string
	nativeTop                                                                        string
	Error                                                                            *LiveFunction
	ErrorPrototype                                                                   *LiveOrdinaryObject
	TypeErrorPrototype, RangeErrorPrototype, SyntaxErrorPrototype, URIErrorPrototype *LiveOrdinaryObject
	Coercion                                                                         LiveCoercion
	Functions                                                                        LiveFunctionContext
	ArgumentLimit                                                                    int
	// Explicit host sources keep clock/random provenance outside math logic.
	Now, Random func() float64
	// DateLocation supplies the host's IANA time zone, including historical
	// offsets. Nil keeps the existing declared fixed-offset/UTC profile.
	DateLocation *time.Location
	DateZoneName string
	// LegacyMathPow selects the separately identified V8 legacy algorithm.
	// The default uses the current Node/Darwin profile under differential test.
	LegacyMathPow bool
	// regExpInputs caches the decoded subject of recent RegExp execs.
	regExpInputs [2]*liveRegExpInput
	regExpNext   int
	// unitsCache holds recent long strings' UTF-16 units for stringUnits.
	unitsCache [4]liveUnitsEntry
	unitsNext  int
	// BrowserHostSources: host functions report "[native code]" instead of a
	// Node JavaScript body. See InstallNodeBtoa.
	BrowserHostSources bool
	joining            map[*LiveArray]bool
}

type LiveErrorObject struct{ *LiveOrdinaryObject }

// LiveCoreRealmOptions adjusts how the realm is built. The defaults reproduce
// the observed engine shape exactly.
type LiveCoreRealmOptions struct {
	// DeferGlobalValueSeal creates NaN, Infinity and undefined as configurable
	// so a caller can place them in a declared global insertion order, then
	// calls SealGlobalValueProperties to restore the observed attributes. The
	// 904 program enumerates Object.getOwnPropertyNames(window) and reads that
	// list by index, so insertion order is itself observable.
	DeferGlobalValueSeal bool
}

func NewLiveCoreRealm() (*LiveCoreRealm, error) {
	return NewLiveCoreRealmWith(LiveCoreRealmOptions{})
}

func NewLiveCoreRealmWith(options LiveCoreRealmOptions) (*LiveCoreRealm, error) {
	r := &LiveCoreRealm{}
	var err error
	r.Coercion = LiveCoercion{
		TypeError:   func(message string) error { return r.exception(r.TypeErrorPrototype, message) },
		RangeError:  func(message string) error { return r.exception(r.RangeErrorPrototype, message) },
		SyntaxError: func(message string) error { return r.exception(r.SyntaxErrorPrototype, message) },
	}
	r.ObjectPrototype, err = NewLiveOrdinaryObject(LivePrimitive(Null()), r.Coercion)
	if err != nil {
		return nil, err
	}
	r.Global, err = NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return nil, err
	}
	r.Functions = LiveFunctionContext{Global: LiveValue{Object: r.Global}, ObjectPrototype: LiveValue{Object: r.ObjectPrototype}, FunctionPrototype: LiveValue{Object: r.ObjectPrototype}, Coercion: r.Coercion}
	r.FunctionPrototype, err = NewLiveFunction(r.Functions, LiveFunctionOptions{Name: "", Native: true, Strict: true, Source: "function () { [native code] }"}, func(LiveValue, []LiveValue) (LiveValue, error) { return LivePrimitive(Undefined()), nil })
	if err != nil {
		return nil, err
	}
	r.Functions.FunctionPrototype = LiveValue{Object: r.FunctionPrototype}
	r.ArrayPrototype, err = NewLiveArray(LiveValue{Object: r.ObjectPrototype}, r.Coercion, 0)
	if err != nil {
		return nil, err
	}
	r.ErrorPrototype, err = NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return nil, err
	}
	if err = r.define(r.ErrorPrototype, "name", LivePrimitive(String("Error"))); err != nil {
		return nil, err
	}
	if err = r.define(r.ErrorPrototype, "message", LivePrimitive(String(""))); err != nil {
		return nil, err
	}
	for _, item := range []struct {
		name   string
		target **LiveOrdinaryObject
	}{{"TypeError", &r.TypeErrorPrototype}, {"RangeError", &r.RangeErrorPrototype}, {"SyntaxError", &r.SyntaxErrorPrototype}, {"URIError", &r.URIErrorPrototype}} {
		*item.target, err = NewLiveOrdinaryObject(LiveValue{Object: r.ErrorPrototype}, r.Coercion)
		if err != nil {
			return nil, err
		}
		if err = r.define(*item.target, "name", LivePrimitive(String(item.name))); err != nil {
			return nil, err
		}
		if err = r.define(*item.target, "message", LivePrimitive(String(""))); err != nil {
			return nil, err
		}
	}
	r.Object, err = r.NativeFunction("Object", 1, true, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		v := liveArgument(args, 0)
		if v.Object != nil {
			return v, nil
		}
		if !liveNullish(v) {
			return r.ToObject(v)
		}
		o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		return LiveValue{Object: o}, err
	})
	if err != nil {
		return nil, err
	}
	r.Function, err = r.NativeFunction("Function", 1, true, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		return r.compileDynamicFunction(args)
	})
	if err != nil {
		return nil, err
	}
	r.Array, err = r.NativeFunction("Array", 1, true, func(_ LiveValue, args []LiveValue) (LiveValue, error) { return r.newArray(args) })
	if err != nil {
		return nil, err
	}
	for _, item := range []struct {
		name        string
		constructor *LiveFunction
		prototype   LiveObject
	}{{"Object", r.Object, r.ObjectPrototype}, {"Function", r.Function, r.FunctionPrototype}, {"Array", r.Array, r.ArrayPrototype}} {
		if _, err = item.constructor.DefineOwnProperty(LivePrimitive(String("prototype")), LiveProperty{Value: LiveValue{Object: item.prototype}}); err != nil {
			return nil, err
		}
		if err = r.define(item.prototype, "constructor", LiveValue{Object: item.constructor}); err != nil {
			return nil, err
		}
		if err = r.define(r.Global, item.name, LiveValue{Object: item.constructor}); err != nil {
			return nil, err
		}
		constructor := item.constructor
		constructor.construct = func(args []LiveValue) (LiveValue, error) { return constructor.Call(LivePrimitive(Undefined()), args) }
	}
	define, err := r.NativeFunction("defineProperty", 3, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		return LiveObjectDefineProperty(liveArgument(args, 0), liveArgument(args, 1), liveArgument(args, 2), r.Coercion)
	})
	if err != nil {
		return nil, err
	}
	if err = r.define(r.Object, "defineProperty", LiveValue{Object: define}); err != nil {
		return nil, err
	}
	apply, err := r.NativeFunction("apply", 2, false, func(target LiveValue, args []LiveValue) (LiveValue, error) {
		return LiveApplyWithCoercion(target, liveArgument(args, 0), liveArgument(args, 1), r.ArgumentLimit, r.Coercion)
	})
	if err != nil {
		return nil, err
	}
	if err = r.define(r.FunctionPrototype, "apply", LiveValue{Object: apply}); err != nil {
		return nil, err
	}
	call, err := r.NativeFunction("call", 1, false, func(target LiveValue, args []LiveValue) (LiveValue, error) {
		if !liveIsCallable(target) {
			return LiveValue{}, r.Coercion.typeError("Function.call receiver is not callable")
		}
		receiver := liveArgument(args, 0)
		values := []LiveValue{}
		if len(args) > 1 {
			values = args[1:]
		}
		return liveInvoke(target, receiver, values)
	})
	if err != nil {
		return nil, err
	}
	if err = r.define(r.FunctionPrototype, "call", LiveValue{Object: call}); err != nil {
		return nil, err
	}
	if err = r.installSlice(); err != nil {
		return nil, err
	}
	concat, err := r.NativeFunction("concat", 1, false, r.arrayConcat)
	if err != nil {
		return nil, err
	}
	if err = r.define(r.ArrayPrototype, "concat", LiveValue{Object: concat}); err != nil {
		return nil, err
	}
	splice, err := r.NativeFunction("splice", 2, false, r.arraySplice)
	if err != nil {
		return nil, err
	}
	if err = r.define(r.ArrayPrototype, "splice", LiveValue{Object: splice}); err != nil {
		return nil, err
	}
	if err = r.installBoxing(); err != nil {
		return nil, err
	}
	if err = r.installError(); err != nil {
		return nil, err
	}
	// Immediately after Error: every NativeError inherits from it and from
	// Error.prototype, and the realm's own thrown errors must satisfy
	// instanceof against these globals (liveerrorctors.go).
	if err = r.installErrorConstructors(); err != nil {
		return nil, err
	}
	if err = r.installMath(); err != nil {
		return nil, err
	}
	if err = r.installRegExp(); err != nil {
		return nil, err
	}
	if err = r.installGlobals(); err != nil {
		return nil, err
	}
	if err = r.installJoin(); err != nil {
		return nil, err
	}
	if err = r.installJSON(); err != nil {
		return nil, err
	}
	if err = r.installBind(); err != nil {
		return nil, err
	}
	if err = r.installUnshift(); err != nil {
		return nil, err
	}
	if err = r.installArrayIsArray(); err != nil {
		return nil, err
	}
	if err = r.installSymbolConstructor(); err != nil {
		return nil, err
	}
	if err = r.installPromise(); err != nil {
		return nil, err
	}
	if err = r.installForEach(); err != nil {
		return nil, err
	}
	if err = r.installMap(); err != nil {
		return nil, err
	}
	if err = r.installURI(); err != nil {
		return nil, err
	}
	if err = r.installStringMethods(); err != nil {
		return nil, err
	}
	if err = r.installStringIterator(); err != nil {
		return nil, err
	}
	if err = r.installArrayFrom(); err != nil {
		return nil, err
	}
	// globalThis: writable, non-enumerable, configurable data property; observed
	// in Node, goja and Frida QJS (evidence/2026-10-17/globalthis/original/).
	if err = r.define(r.Global, "globalThis", LiveValue{Object: r.Global}); err != nil {
		return nil, err
	}
	push, err := r.NativeFunction("push", 1, false, r.arrayPush)
	if err != nil {
		return nil, err
	}
	if err = r.define(r.ArrayPrototype, "push", LiveValue{Object: push}); err != nil {
		return nil, err
	}
	// The three global value properties. Observed in Node, goja and Frida QJS as
	// non-writable, non-enumerable, non-configurable data properties
	// (vm/testdata/liveglobalvalues-original.json). The 904 program reads
	// global NaN and branches on x !== x, so their absence changes control flow.
	// goja reports a different NaN payload; Node is the baseline.
	for _, item := range []struct {
		name  string
		value LiveValue
	}{
		// V8.s NaN is the quiet NaN with a zero payload; Go.s liveCanonicalNaN() and goja
		// both carry payload bit 1, so the baseline bits are spelled out.
		{"NaN", LivePrimitive(Number(math.Float64frombits(0x7ff8000000000000)))},
		{"Infinity", LivePrimitive(Number(math.Inf(1)))},
		{"undefined", LivePrimitive(Undefined())},
	} {
		ok, err := r.Global.DefineOwnProperty(LivePrimitive(String(item.name)),
			LiveProperty{Value: item.value, Configurable: options.DeferGlobalValueSeal})
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("global value property %q rejected", item.name)
		}
	}
	if err = r.installReflection(); err != nil {
		return nil, err
	}
	if err = r.installBinary(); err != nil {
		return nil, err
	}
	// Proxy: real rather than a thrower, because the program probes for it by
	// reading an error's stack for the word "Proxy" (see liveproxy.go).
	if err = r.installProxy(); err != nil {
		return nil, err
	}
	// The multi-byte typed views, after installBinary has built
	// TypedArrayPrototype and ArrayBuffer that they hang off.
	if err = r.installTypedViews(); err != nil {
		return nil, err
	}
	if err = r.installArrayIterator(); err != nil {
		return nil, err
	}
	if err = r.installTextEncoder(); err != nil {
		return nil, err
	}
	if err = r.installSearch(); err != nil {
		return nil, err
	}
	if err = r.installTypedArrayStringify(); err != nil {
		return nil, err
	}
	if err = r.installMatch(); err != nil {
		return nil, err
	}
	if err = r.installProtoExtras(); err != nil {
		return nil, err
	}
	if err = r.installArrayExtras(); err != nil {
		return nil, err
	}
	if err = r.installArraySort(); err != nil {
		return nil, err
	}
	if err = r.installCollections(); err != nil {
		return nil, err
	}
	if err = r.installProtoAccessor(); err != nil {
		return nil, err
	}
	if err = r.installObjectPrototypeExtras(); err != nil {
		return nil, err
	}
	if err = r.installTypedArrayIterationMethods(); err != nil {
		return nil, err
	}
	return r, nil
}

func liveArgument(args []LiveValue, index int) LiveValue {
	if index < len(args) {
		return args[index]
	}
	return LivePrimitive(Undefined())
}
func (r *LiveCoreRealm) define(object LiveObject, key string, value LiveValue) error {
	owner, ok := object.(LiveOwnPropertyObject)
	if !ok {
		return fmt.Errorf("intrinsic definition requires property storage")
	}
	success, err := owner.DefineOwnProperty(LivePrimitive(String(key)), LiveProperty{Value: value, Writable: true, Configurable: true})
	if err != nil {
		return err
	}
	if !success {
		return fmt.Errorf("initial intrinsic property rejected")
	}
	return nil
}
func (r *LiveCoreRealm) exception(prototype *LiveOrdinaryObject, message string) error {
	if prototype == nil {
		return fmt.Errorf("intrinsic error prototype not initialized")
	}
	o, err := NewLiveOrdinaryObject(LiveValue{Object: prototype}, r.Coercion)
	if err != nil {
		return err
	}
	value := &LiveErrorObject{o}
	o.identity = value
	if err = r.installErrorStack(o); err != nil {
		return err
	}
	if err = r.define(value, "message", LivePrimitive(String(message))); err != nil {
		return err
	}
	return &LiveThrown{Value: LiveValue{Object: value}}
}
func (r *LiveCoreRealm) NativeFunction(name string, length float64, constructor bool, body func(LiveValue, []LiveValue) (LiveValue, error)) (*LiveFunction, error) {
	return NewLiveFunction(r.Functions, LiveFunctionOptions{Name: name, Length: length, Native: true, Strict: true, Constructor: constructor, Source: "function " + name + "() { [native code] }"}, body)
}
func (r *LiveCoreRealm) newArray(args []LiveValue) (LiveValue, error) {
	length := uint32(len(args))
	elements := args
	if len(args) == 1 && args[0].Object == nil && args[0].Symbol == nil && args[0].Primitive.Kind == KindNumber {
		n := args[0].Primitive.Num
		length = toUint32(n)
		if float64(length) != n {
			return LiveValue{}, r.Coercion.rangeError("invalid array length")
		}
		elements = nil
	}
	a, err := NewLiveArray(LiveValue{Object: r.ArrayPrototype}, r.Coercion, length)
	if err != nil {
		return LiveValue{}, err
	}
	for i, v := range elements {
		if err = a.Set(LivePrimitive(String(strconv.Itoa(i))), v); err != nil {
			return LiveValue{}, err
		}
	}
	return LiveValue{Object: a}, nil
}

// LiveApplyWithCoercion preserves target validation, ToLength callbacks and
// ordered indexed reads. Resource exhaustion remains a Go error, not a JS throw.
func LiveApplyWithCoercion(target, receiver, list LiveValue, limit int, c LiveCoercion) (LiveValue, error) {
	if !liveIsCallable(target) {
		return LiveValue{}, c.typeError("Function.apply receiver is not callable")
	}
	values := []LiveValue{}
	if !liveNullish(list) {
		if list.Object == nil {
			return LiveValue{}, c.typeError("apply arguments must be an object")
		}
		length, err := list.Object.Get(LivePrimitive(String("length")))
		if err != nil {
			return LiveValue{}, err
		}
		n, err := c.ToNumber(length)
		if err != nil {
			return LiveValue{}, err
		}
		if math.IsNaN(n) || n < 0 {
			n = 0
		}
		n = math.Trunc(n)
		if n > 9007199254740991 {
			n = 9007199254740991
		}
		if n > float64(liveArgumentLimit(limit)) {
			return LiveValue{}, fmt.Errorf("apply exceeds configured argument limit")
		}
		for index := 0; index < int(n); index++ {
			value, err := list.Object.Get(LivePrimitive(String(strconv.Itoa(index))))
			if err != nil {
				return LiveValue{}, err
			}
			values = append(values, value)
		}
	}
	return liveInvoke(target, receiver, values)
}

func (r *LiveCoreRealm) HandlerIO() LiveHandlerIO {
	return LiveHandlerIO{
		Coercion:    &r.Coercion,
		GetProperty: r.GetProperty, SetProperty: r.SetProperty,
		Literal: func(array bool) (LiveValue, error) {
			if array {
				return r.newArray(nil)
			}
			o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			return LiveValue{Object: o}, err
		},
		ResolveGlobal: func(name string) (LiveValue, error) { return r.Global.Get(LivePrimitive(String(name))) },
		ResolveArray: func() (func(LiveValue) (LiveValue, error), error) {
			constructor, err := r.Global.Get(LivePrimitive(String("Array")))
			if err != nil {
				return nil, err
			}
			return func(v LiveValue) (LiveValue, error) {
				if !liveIsConstructor(constructor) {
					return LiveValue{}, r.Coercion.typeError("Array is not a constructor")
				}
				return constructor.Object.(LiveConstructable).Construct([]LiveValue{v})
			}, nil
		},
		ForIn: LiveOrdinaryForIn,
	}
}

// Array.isArray: true only for Array exotic objects; the receiver is ignored.
// Observed identically in Node, goja and Frida QJS
// (evidence/2026-10-17/isarray/original/). This realm has no Proxy objects, so
// the observed Proxy target forwarding and revoked-Proxy TypeError do not apply.
func (r *LiveCoreRealm) installArrayIsArray() error {
	f, err := r.NativeFunction("isArray", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		_, ok := liveArgument(args, 0).Object.(*LiveArray)
		return LivePrimitive(Bool(ok)), nil
	})
	if err != nil {
		return err
	}
	return r.define(r.Array, "isArray", LiveValue{Object: f})
}

// liveGlobalValueProperties are the three global value properties, in the order
// the realm defines them.
var liveGlobalValueProperties = []string{"NaN", "Infinity", "undefined"}

// SealGlobalValueProperties restores the observed attributes of NaN, Infinity
// and undefined: non-writable, non-enumerable and non-configurable. It is only
// needed after building the realm with DeferGlobalValueSeal.
func (r *LiveCoreRealm) SealGlobalValueProperties() error {
	for _, name := range liveGlobalValueProperties {
		key := LivePrimitive(String(name))
		property, present, err := r.Global.OwnProperty(key)
		if err != nil {
			return err
		}
		if !present {
			return fmt.Errorf("global value property %q is absent", name)
		}
		ok, err := r.Global.DefineOwnProperty(key, LiveProperty{Value: property.Value})
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("global value property %q could not be sealed", name)
		}
	}
	return nil
}
