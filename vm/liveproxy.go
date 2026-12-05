package vm

import "fmt"

// Proxy.
//
// `Proxy` was an existence-only stub that THROWS when invoked, and the live
// program is the reason that matters: it does not use Proxy as a capability, it
// probes for it. Read from operands at steps 188,757-188,761 of the fingerprint
// run:
//
//	188,757  op 87   call(..., "Proxy")  -> "TypeError: String.prototype..."
//	188,760          .stack
//	188,761          .indexOf("Proxy")   -> -1
//
// It provokes an error and asks whether the word "Proxy" shows up in the stack,
// which is exactly how a Proxy-wrapped native function leaks. Our stub threw
// 48 times in one run — the largest throw count in the whole program — and its
// MESSAGE contains the word `Proxy`, so the realm was answering an
// anti-instrumentation probe with a string that says "Proxy" in it. Chrome's
// `new Proxy({}, {})` simply succeeds, so the fix is to be real.
//
// Scope is the four traps this engine can actually route through its own
// interfaces: get, set, has and deleteProperty, plus getPrototypeOf. Each falls
// back to the target when the handler does not supply it, which is the
// specified behaviour.
//
// The rest are NOT implemented, and are named here as boundaries rather than
// approximated: ownKeys, apply, construct, defineProperty,
// getOwnPropertyDescriptor, preventExtensions, isExtensible and
// setPrototypeOf. The two descriptor traps are omitted specifically because
// this package has LiveToPropertyDescriptor but no inverse, so supporting them
// would mean inventing a descriptor-to-object conversion and a trap invariant
// to go with it. Nothing observed in this program reaches any of them.
//
// Proxy.revocable is likewise absent: it needs a revoked-state invariant across
// every trap, and no observation calls for it.

// LiveProxy is a proxy exotic object.
type LiveProxy struct {
	*LiveOrdinaryObject
	target  LiveObject
	handler LiveObject
	realm   *LiveCoreRealm
}

// trap returns the handler's trap function when it has a callable one.
func (p *LiveProxy) trap(name string) (LiveCallable, bool) {
	value, err := p.handler.Get(LivePrimitive(String(name)))
	if err != nil || value.Object == nil {
		return nil, false
	}
	callable, ok := value.Object.(LiveCallable)
	return callable, ok
}

func (p *LiveProxy) Get(key LiveValue) (LiveValue, error) {
	k, err := p.Coercion.ToPropertyKey(key)
	if err != nil {
		return LiveValue{}, err
	}
	if fn, ok := p.trap("get"); ok {
		return fn.Call(LiveValue{Object: p.handler},
			[]LiveValue{{Object: p.target}, k, {Object: p}})
	}
	return p.target.Get(k)
}

func (p *LiveProxy) Set(key, value LiveValue) error {
	k, err := p.Coercion.ToPropertyKey(key)
	if err != nil {
		return err
	}
	if fn, ok := p.trap("set"); ok {
		_, callErr := fn.Call(LiveValue{Object: p.handler},
			[]LiveValue{{Object: p.target}, k, value, {Object: p}})
		return callErr
	}
	return p.target.Set(k, value)
}

// SetWithReceiver is [[Set]] with an explicit receiver.
//
// Its absence was a silent correctness hole, not a missing feature. LiveProxy
// embeds *LiveOrdinaryObject, which DOES satisfy LiveReceiverSetter, so every
// caller that prefers the receiver-aware path — Array.prototype.sort's
// write-back among them — type-asserted successfully and wrote straight into
// the proxy's own storage, never invoking the `set` trap. Measured against a
// real browser body: our trap log for a sorted 2-element proxy ended
// `g:sort,g:length,h:0,g:0,h:1,g:1` where Chrome's continues
// `s:0,gpd:0,dfp:0,s:1,gpd:1,dfp:1`. The missing `s:` entries are this.
//
// The trap's boolean result is honoured here, which is what lets a refusing
// `set` trap reach the caller's own TypeError instead of looking like success.
func (p *LiveProxy) SetWithReceiver(key, value, receiver LiveValue) (bool, error) {
	k, err := p.Coercion.ToPropertyKey(key)
	if err != nil {
		return false, err
	}
	if fn, ok := p.trap("set"); ok {
		result, callErr := fn.Call(LiveValue{Object: p.handler},
			[]LiveValue{{Object: p.target}, k, value, receiver})
		if callErr != nil {
			return false, callErr
		}
		return liveTruthy(result), nil
	}
	return p.LiveOrdinaryObject.SetWithReceiver(k, value, receiver)
}

func (p *LiveProxy) Has(key LiveValue) (bool, error) {
	k, err := p.Coercion.ToPropertyKey(key)
	if err != nil {
		return false, err
	}
	if fn, ok := p.trap("has"); ok {
		result, callErr := fn.Call(LiveValue{Object: p.handler},
			[]LiveValue{{Object: p.target}, k})
		if callErr != nil {
			return false, callErr
		}
		return liveTruthy(result), nil
	}
	return p.target.Has(k)
}

// Delete implements the deleteProperty trap, through the same optional
// interface livereflect.go uses.
func (p *LiveProxy) Delete(key LiveValue) (bool, error) {
	k, err := p.Coercion.ToPropertyKey(key)
	if err != nil {
		return false, err
	}
	if fn, ok := p.trap("deleteProperty"); ok {
		result, callErr := fn.Call(LiveValue{Object: p.handler},
			[]LiveValue{{Object: p.target}, k})
		if callErr != nil {
			return false, callErr
		}
		return liveTruthy(result), nil
	}
	if deleter, ok := p.target.(interface {
		Delete(LiveValue) (bool, error)
	}); ok {
		return deleter.Delete(k)
	}
	return false, nil
}

// GetPrototypeOf implements the getPrototypeOf trap.
func (p *LiveProxy) GetPrototypeOf() (LiveValue, error) {
	if fn, ok := p.trap("getPrototypeOf"); ok {
		return fn.Call(LiveValue{Object: p.handler}, []LiveValue{{Object: p.target}})
	}
	if getter, ok := p.target.(interface {
		GetPrototypeOf() (LiveValue, error)
	}); ok {
		return getter.GetPrototypeOf()
	}
	return LivePrimitive(Null()), nil
}

// installProxy defines the Proxy global.
func (r *LiveCoreRealm) installProxy() error {
	prototype, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	constructor, err := r.NativeFunction("Proxy", 2, true, func(LiveValue, []LiveValue) (LiveValue, error) {
		// Chrome's own wording, so even the refusal reads like a browser's.
		return LiveValue{}, r.Coercion.typeError("Constructor Proxy requires 'new'")
	})
	if err != nil {
		return err
	}
	constructor.construct = func(args []LiveValue) (LiveValue, error) {
		target, handler := liveArgument(args, 0), liveArgument(args, 1)
		if target.Object == nil || handler.Object == nil {
			return LiveValue{}, r.Coercion.typeError("Cannot create proxy with a non-object as target or handler")
		}
		object, e := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if e != nil {
			return LiveValue{}, e
		}
		return LiveValue{Object: &LiveProxy{LiveOrdinaryObject: object,
			target: target.Object, handler: handler.Object, realm: r}}, nil
	}
	// Proxy has NO prototype property in any browser: `Proxy.prototype` is
	// undefined, which is itself a thing a detector can read. The internal
	// prototype object above exists only so the constructor is an ordinary
	// function object; it is deliberately not exposed.
	_ = prototype
	return r.define(r.Global, "Proxy", LiveValue{Object: constructor})
}

// The two descriptor traps.
//
// This file used to say they were omitted because the package "has
// LiveToPropertyDescriptor but no inverse" and because "nothing observed in
// this program reaches any of them". Both halves were wrong:
// propertyDescriptorValue is the inverse and has been there all along, used by
// Reflect.getOwnPropertyDescriptor, and a real browser /tl body records Proxy
// trap logs containing `gpd:` and `dfp:` entries.
//
// Measured, for Array.prototype.sort over a two-element proxy:
//
//	browser  g:sort,g:length,h:0,g:0,h:1,g:1,s:0,gpd:0,dfp:0,s:1,gpd:1,dfp:1
//	ours     g:sort,g:length,h:0,g:0,h:1,g:1,s:0,s:1
//
// The `s:` entries arrived with SetWithReceiver above. The gpd/dfp pairs are
// the RE-ENTRY: the handler's `set` trap forwards through Reflect.set with the
// proxy as receiver, so OrdinarySetWithOwnDescriptor consults the receiver's
// own property and then defines on it — two more trap calls, on the proxy.
//
// Both are strictly additive. Without a trap on the handler they defer to the
// embedded ordinary object, exactly as before they existed. That is not
// fastidiousness: forwarding the no-trap path to the TARGET instead stopped
// the live program posting a /tl body at all, because the realm's own writes
// onto the proxy object stopped being visible.

// OwnProperty is [[GetOwnProperty]] with the getOwnPropertyDescriptor trap.
func (p *LiveProxy) OwnProperty(key LiveValue) (LiveProperty, bool, error) {
	k, err := p.Coercion.ToPropertyKey(key)
	if err != nil {
		return LiveProperty{}, false, err
	}
	fn, ok := p.trap("getOwnPropertyDescriptor")
	if !ok {
		// No trap: the TARGET's own property (the embedded ordinary object is
		// only storage and is always empty).
		owner, isOwner := p.target.(interface {
			OwnProperty(LiveValue) (LiveProperty, bool, error)
		})
		if !isOwner {
			return LiveProperty{}, false, nil
		}
		return owner.OwnProperty(k)
	}
	result, err := fn.Call(LiveValue{Object: p.handler},
		[]LiveValue{{Object: p.target}, k})
	if err != nil {
		return LiveProperty{}, false, err
	}
	if result.Object == nil {
		if result.Symbol == nil && result.Primitive.Kind == KindUndefined {
			return LiveProperty{}, false, nil
		}
		return LiveProperty{}, false, p.Coercion.typeError(
			"'getOwnPropertyDescriptor' on proxy: trap returned neither object nor undefined")
	}
	update, err := LiveToPropertyDescriptor(result, p.Coercion)
	if err != nil {
		return LiveProperty{}, false, err
	}
	// CompletePropertyDescriptor: a trap may answer a partial object and the
	// result has to read as a whole descriptor.
	property := update.Property
	if update.HasGetter || update.HasSetter {
		property.Accessor = true
	}
	return property, true, nil
}

// DefineOwnProperty is [[DefineOwnProperty]] with the defineProperty trap.
func (p *LiveProxy) DefineOwnProperty(key LiveValue, property LiveProperty) (bool, error) {
	k, err := p.Coercion.ToPropertyKey(key)
	if err != nil {
		return false, err
	}
	fn, ok := p.trap("defineProperty")
	if !ok {
		return p.LiveOrdinaryObject.DefineOwnProperty(k, property)
	}
	descriptor, err := p.realm.propertyDescriptorValue(property, true)
	if err != nil {
		return false, err
	}
	result, err := fn.Call(LiveValue{Object: p.handler},
		[]LiveValue{{Object: p.target}, k, descriptor})
	if err != nil {
		return false, err
	}
	return liveTruthy(result), nil
}

// DefinePropertyDescriptor routes a PARTIAL descriptor through the same trap,
// so Object.defineProperty on a proxy reaches the handler rather than the
// embedded object.
func (p *LiveProxy) DefinePropertyDescriptor(key LiveValue, update LivePropertyUpdate) (bool, error) {
	k, err := p.Coercion.ToPropertyKey(key)
	if err != nil {
		return false, err
	}
	if _, ok := p.trap("defineProperty"); !ok {
		return liveApplyPropertyUpdate(p.LiveOrdinaryObject, k, update)
	}
	property := update.Property
	if update.HasGetter || update.HasSetter {
		property.Accessor = true
	}
	return p.DefineOwnProperty(k, property)
}

// Apply and construct are enabled for proxies whose targets support the same
// operation. Go interfaces are static, so IsCallable supplies the target-aware
// predicate used by typeof and every invocation boundary.
//
// Two stable browser rows need them:
//
//	g:apply,g:length,g:Symbol(Symbol.toPrimitive),g:toString,a:function () { [native code] }
//	g:call,g:Symbol(Symbol.toPrimitive),g:toString,a:function () { [native code] }
//
// Two supporting details are required. argumentList must build a literal
// argument list rather than invoke the Array constructor, whose one numeric
// argument form creates a hole-filled array. Function.prototype.toString must
// also recognise a callable proxy and return V8's anonymous native source;
// without that source rule the collector aborts after taking the callable path.
//
// The argument-list distinction is kept explicit below:
// realm.newArray implements the Array CONSTRUCTOR, so a single numeric
// argument means `new Array(n)` — a hole-filled array of LENGTH n, not the
// one-element list [n].

func (p *LiveProxy) IsCallable() bool {
	_, ok := p.target.(LiveCallable)
	return ok
}

func (p *LiveProxy) IsConstructor() bool {
	return liveIsConstructor(LiveValue{Object: p.target})
}

// FunctionSource implements Function.prototype.toString for callable proxies.
// V8 deliberately hides the target's source and renders every callable Proxy
// as an anonymous native function, including proxies whose target has a name.
// Function.prototype.toString checks IsCallable before consulting this method,
// so a proxy over a non-callable target still throws as required.
func (p *LiveProxy) FunctionSource() string { return "function () { [native code] }" }

func (p *LiveProxy) Call(this LiveValue, args []LiveValue) (LiveValue, error) {
	target, ok := p.target.(LiveCallable)
	if !ok {
		return LiveValue{}, p.Coercion.typeError("proxy is not a function")
	}
	fn, hasTrap := p.trap("apply")
	if !hasTrap {
		return target.Call(this, args)
	}
	list, err := p.argumentList(args)
	if err != nil {
		return LiveValue{}, err
	}
	return fn.Call(LiveValue{Object: p.handler},
		[]LiveValue{{Object: p.target}, this, list})
}

func (p *LiveProxy) Construct(args []LiveValue) (LiveValue, error) {
	return p.ConstructWithNewTarget(args, LiveValue{Object: p})
}

func (p *LiveProxy) ConstructWithNewTarget(args []LiveValue, newTarget LiveValue) (LiveValue, error) {
	_, ok := p.target.(LiveConstructable)
	if !ok || !p.IsConstructor() {
		return LiveValue{}, p.Coercion.typeError("proxy is not a constructor")
	}
	fn, hasTrap := p.trap("construct")
	if !hasTrap {
		return liveConstruct(LiveValue{Object: p.target}, args, newTarget)
	}
	list, err := p.argumentList(args)
	if err != nil {
		return LiveValue{}, err
	}
	result, err := fn.Call(LiveValue{Object: p.handler},
		[]LiveValue{{Object: p.target}, list, newTarget})
	if err != nil {
		return LiveValue{}, err
	}
	if result.Object == nil {
		return LiveValue{}, p.Coercion.typeError("'construct' on proxy: trap returned non-object")
	}
	return result, nil
}

// argumentList builds the array a trap receives.
//
// NOT realm.newArray: that implements the Array CONSTRUCTOR, so a single
// numeric argument means `new Array(n)` — a hole-filled array of LENGTH n
// rather than the one-element list [n].
func (p *LiveProxy) argumentList(args []LiveValue) (LiveValue, error) {
	list, err := NewLiveArray(LiveValue{Object: p.realm.ArrayPrototype}, p.Coercion, 0)
	if err != nil {
		return LiveValue{}, err
	}
	for index, value := range args {
		if err = list.Set(LivePrimitive(String(FormatNumber(float64(index)))), value); err != nil {
			return LiveValue{}, err
		}
	}
	return LiveValue{Object: list}, nil
}

// OrdinaryOwnKeys is [[OwnPropertyKeys]] with the ownKeys trap: the trap's
// result through CreateListFromArrayLike(String, Symbol), else the target's
// keys. Without it every key query on a Proxy read the empty embedded object
// and never called the trap (decrypted real bodies rows 48/164/174/376/379:
// Chrome logs the ownKeys trap, ours logged nothing; §11.72).
func (p *LiveProxy) OrdinaryOwnKeys() ([]LiveValue, error) {
	fn, ok := p.trap("ownKeys")
	if !ok {
		return liveOwnKeys(p.target)
	}
	result, err := fn.Call(LiveValue{Object: p.handler}, []LiveValue{{Object: p.target}})
	if err != nil {
		return nil, err
	}
	if result.Object == nil {
		return nil, p.Coercion.typeError("CreateListFromArrayLike called on non-object")
	}
	lengthValue, err := result.Object.Get(LivePrimitive(String("length")))
	if err != nil {
		return nil, err
	}
	length, err := p.Coercion.ToNumber(lengthValue)
	if err != nil {
		return nil, err
	}
	keys := []LiveValue{}
	seen := map[string]bool{}
	for i := 0; i < int(length); i++ {
		key, err := result.Object.Get(LivePrimitive(String(fmt.Sprint(i))))
		if err != nil {
			return nil, err
		}
		if key.Object != nil || (key.Symbol == nil && key.Primitive.Kind != KindString) {
			return nil, p.Coercion.typeError(fmt.Sprintf("%s is not a valid property name", key.Primitive.Source()))
		}
		id := key.Primitive.Str
		if key.Symbol != nil {
			id = fmt.Sprintf("symbol:%p", key.Symbol)
		}
		if seen[id] {
			return nil, p.Coercion.typeError("'ownKeys' on proxy: trap returned duplicate entries")
		}
		seen[id] = true
		keys = append(keys, key)
	}
	return keys, nil
}

// NewProxy builds new Proxy(target, handler) from Go, for host fixtures that
// need trap behaviour (e.g. a cross-origin WindowProxy).
func (r *LiveCoreRealm) NewProxy(target, handler LiveObject) (LiveObject, error) {
	object, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return nil, err
	}
	return &LiveProxy{LiveOrdinaryObject: object, target: target, handler: handler, realm: r}, nil
}
