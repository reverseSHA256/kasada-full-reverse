package vm

import "fmt"

// LiveRegenerator ports the static object graph of the regenerator-runtime
// IIFE bundled in ips-live.js (offset 611812, 6,295 units, SHA-256
// f55a2e1e...). Only behavior observed identically in Node, goja and Frida QJS
// is implemented (evidence/2026-10-17/regenerator/original/): the d/g/m
// functions, Gp (E) over %IteratorPrototype%, its descriptors, mark,
// isGeneratorFunction and awrap. wrap, _invoke, AsyncIterator, async, keys and
// values are explicit Go boundaries until their semantics are observed.
type LiveRegenerator struct {
	Exports                      *LiveOrdinaryObject
	Generator, GeneratorFunction *LiveFunction       // d, g
	GeneratorFunctionPrototype   *LiveFunction       // m
	GeneratorPrototype           *LiveOrdinaryObject // E
}

func InstallLiveRegenerator(r *LiveCoreRealm) (*LiveRegenerator, error) {
	key := func(s string) LiveValue { return LivePrimitive(String(s)) }
	obj := func(v LiveObject) LiveValue { return LiveValue{Object: v} }
	undefined := LivePrimitive(Undefined())
	boundary := func(name string) func(LiveValue, []LiveValue) (LiveValue, error) {
		return func(LiveValue, []LiveValue) (LiveValue, error) {
			return LiveValue{}, fmt.Errorf("regenerator %s semantics are not established", name)
		}
	}
	// u(t,r,e): defineProperty enumerable/configurable/writable, then t[r].
	u := func(target LiveObject, k LiveValue, v LiveValue) error {
		if ok, err := target.(interface {
			DefineOwnProperty(LiveValue, LiveProperty) (bool, error)
		}).DefineOwnProperty(k, LiveProperty{Value: v, Writable: true, Enumerable: true, Configurable: true}); err != nil {
			return err
		} else if !ok {
			return r.Coercion.typeError("Cannot redefine property")
		}
		return nil
	}
	plain := func(name string) (*LiveFunction, error) {
		return NewLiveFunction(r.Functions, LiveFunctionOptions{Name: name, Constructor: true, Strict: true}, func(LiveValue, []LiveValue) (LiveValue, error) { return undefined, nil })
	}
	d, err := plain("d")
	if err != nil {
		return nil, err
	}
	g, err := plain("g")
	if err != nil {
		return nil, err
	}
	m, err := plain("m")
	if err != nil {
		return nil, err
	}
	exports, err := NewLiveOrdinaryObject(obj(r.ObjectPrototype), r.Coercion)
	if err != nil {
		return nil, err
	}
	set := func(o LiveObject, k string, v LiveValue) error { return o.Set(key(k), v) }
	native := func(name string, length float64, body func(LiveValue, []LiveValue) (LiveValue, error)) (LiveValue, error) {
		f, err := NewLiveFunction(r.Functions, LiveFunctionOptions{Name: name, Length: length, Constructor: true, Strict: true}, body)
		return obj(f), err
	}
	sentinel, err := NewLiveOrdinaryObject(obj(r.ObjectPrototype), r.Coercion)
	if err != nil {
		return nil, err
	}
	core := &liveRegenCore{r: r, sentinel: obj(sentinel), d: obj(d)}
	if err = core.installContext(); err != nil {
		return nil, err
	}
	wrap, err := native("h", 4, core.wrap)
	if err != nil {
		return nil, err
	}
	if err = set(exports, "wrap", wrap); err != nil {
		return nil, err
	}
	// %IteratorPrototype% has @@iterator in this realm, so w = x.
	E, err := NewLiveOrdinaryObject(obj(r.IteratorPrototype), r.Coercion)
	if err != nil {
		return nil, err
	}
	if err = set(m, "prototype", obj(E)); err != nil {
		return nil, err
	}
	if err = set(d, "prototype", obj(E)); err != nil {
		return nil, err
	}
	// return g.prototype=E.constructor=m, m.constructor=g, g.displayName=u(m,c,"GeneratorFunction")
	if err = set(E, "constructor", obj(m)); err != nil {
		return nil, err
	}
	if err = set(g, "prototype", obj(m)); err != nil {
		return nil, err
	}
	if err = set(m, "constructor", obj(g)); err != nil {
		return nil, err
	}
	if err = u(m, LiveToStringTagKey(), key("GeneratorFunction")); err != nil {
		return nil, err
	}
	tag, err := m.Get(LiveToStringTagKey())
	if err != nil {
		return nil, err
	}
	if err = set(g, "displayName", tag); err != nil {
		return nil, err
	}
	// b(E): next/throw/return call this._invoke, which only wrap creates.
	for _, name := range []string{"next", "throw", "return"} {
		// function(t){return this._invoke(r,t)}
		method, err := native("", 1, func(this LiveValue, a []LiveValue) (LiveValue, error) {
			return core.call(this, "_invoke", key(name), liveArgument(a, 0))
		})
		if err != nil {
			return nil, err
		}
		if err = u(E, key(name), method); err != nil {
			return nil, err
		}
	}
	if err = u(E, LiveToStringTagKey(), key("Generator")); err != nil {
		return nil, err
	}
	self, err := native("", 0, func(this LiveValue, _ []LiveValue) (LiveValue, error) { return this, nil })
	if err != nil {
		return nil, err
	}
	if err = E.Set(LiveIteratorKey(), self); err != nil {
		return nil, err
	}
	toString, err := native("", 0, func(LiveValue, []LiveValue) (LiveValue, error) { return key("[object Generator]"), nil })
	if err != nil {
		return nil, err
	}
	if err = set(E, "toString", toString); err != nil {
		return nil, err
	}
	isGen, err := native("", 1, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		t := liveArgument(args, 0)
		if !liveIsCallable(t) {
			return LivePrimitive(Bool(false)), nil
		}
		c, err := t.Object.Get(key("constructor"))
		if err != nil {
			return LiveValue{}, err
		}
		if !liveTruthy(c) {
			return LivePrimitive(Bool(false)), nil
		}
		if c.Object == LiveObject(g) {
			return LivePrimitive(Bool(true)), nil
		}
		name, err := r.GetProperty(c, key("displayName"))
		if err != nil {
			return LiveValue{}, err
		}
		if !liveTruthy(name) {
			if name, err = r.GetProperty(c, key("name")); err != nil {
				return LiveValue{}, err
			}
		}
		same, err := liveStrictEqual(key("GeneratorFunction"), name)
		return LivePrimitive(Bool(same)), err
	})
	if err != nil {
		return nil, err
	}
	if err = set(exports, "isGeneratorFunction", isGen); err != nil {
		return nil, err
	}
	setPrototypeOf, err := r.Object.Get(key("setPrototypeOf"))
	if err != nil {
		return nil, err
	}
	create, err := r.Object.Get(key("create"))
	if err != nil {
		return nil, err
	}
	// mark: Object.setPrototypeOf(t,m), then strict t.prototype=Object.create(E).
	mark, err := native("", 1, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		t := liveArgument(args, 0)
		if _, err := liveInvoke(setPrototypeOf, obj(r.Object), []LiveValue{t, obj(m)}); err != nil {
			return LiveValue{}, err
		}
		p, err := liveInvoke(create, obj(r.Object), []LiveValue{obj(E)})
		if err != nil {
			return LiveValue{}, err
		}
		if t.Object == nil {
			// Strict assignment to a primitive with no inherited setter;
			// observed TypeError for a number receiver.
			return LiveValue{}, r.Coercion.typeError("Cannot create property 'prototype' on primitive")
		}
		ok, err := t.Object.(interface {
			SetWithReceiver(LiveValue, LiveValue, LiveValue) (bool, error)
		}).SetWithReceiver(key("prototype"), p, t)
		if err != nil {
			return LiveValue{}, err
		}
		if !ok {
			return LiveValue{}, r.Coercion.typeError("Cannot assign to read only property 'prototype'")
		}
		return t, nil
	})
	if err != nil {
		return nil, err
	}
	if err = set(exports, "mark", mark); err != nil {
		return nil, err
	}
	awrap, err := native("", 1, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		o, err := NewLiveOrdinaryObject(obj(r.ObjectPrototype), r.Coercion)
		if err != nil {
			return LiveValue{}, err
		}
		return obj(o), o.Set(key("__await"), liveArgument(args, 0))
	})
	if err != nil {
		return nil, err
	}
	// r.keys(t): collect enumerable keys (for-in order), reverse, and return a
	// function e that each call pops a key still present in t, sets
	// e.value/e.done and returns itself; when exhausted sets e.done=true.
	keysFn, err := native("keys", 1, func(_ LiveValue, a []LiveValue) (LiveValue, error) {
		t := liveArgument(a, 0)
		it, err := LiveOrdinaryForIn(t)
		if err != nil {
			return LiveValue{}, err
		}
		list := []LiveValue{}
		for {
			key, done, err := it.Next()
			if err != nil {
				return LiveValue{}, err
			}
			if done {
				break
			}
			list = append(list, key)
		}
		// reverse
		for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
			list[i], list[j] = list[j], list[i]
		}
		var e *LiveFunction
		e, err = NewLiveFunction(r.Functions, LiveFunctionOptions{Name: "", Constructor: true, Strict: true}, func(LiveValue, []LiveValue) (LiveValue, error) {
			for len(list) > 0 {
				n := list[len(list)-1]
				list = list[:len(list)-1]
				present := false
				if t.Object != nil {
					if has, err := t.Object.Has(n); err == nil {
						present = has
					}
				}
				if present {
					if err := core.set(obj(e), "value", n); err != nil {
						return LiveValue{}, err
					}
					if err := core.set(obj(e), "done", LivePrimitive(Bool(false))); err != nil {
						return LiveValue{}, err
					}
					return obj(e), nil
				}
			}
			if err := core.set(obj(e), "done", LivePrimitive(Bool(true))); err != nil {
				return LiveValue{}, err
			}
			return obj(e), nil
		})
		if err != nil {
			return LiveValue{}, err
		}
		return obj(e), nil
	})
	if err != nil {
		return nil, err
	}
	keysValue := keysFn
	// values is no longer a boundary: `yield*` delegation needs it, and the
	// live 904 program reaches a yield* once it stops throwing earlier
	// (remaining.md §2.31e).
	valuesValue, err := native("values", 1, core.values)
	if err != nil {
		return nil, err
	}
	for _, item := range []struct {
		name   string
		length float64
		value  *LiveValue
	}{{"awrap", 1, &awrap}, {"AsyncIterator", 2, nil}, {"async", 5, nil}, {"keys", 1, &keysValue}, {"values", 1, &valuesValue}} {
		v := LiveValue{}
		if item.value != nil {
			v = *item.value
		} else if v, err = native("", item.length, boundary(item.name)); err != nil {
			return nil, err
		}
		if err = set(exports, item.name, v); err != nil {
			return nil, err
		}
	}
	return &LiveRegenerator{Exports: exports, Generator: d, GeneratorFunction: g, GeneratorFunctionPrototype: m, GeneratorPrototype: E}, nil
}
