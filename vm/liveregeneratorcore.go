package vm

import "fmt"

// Regenerator core ported from the exact bundled runtime text (ips-live.js
// offset 611812). Property reads/writes keep the original order: e.g. _invoke
// reads e.delegate once per loop turn, and `e.sent=e._sent=e.arg` reads arg
// once then writes _sent before sent. The IIFE is strict, so writes are strict
// Sets. Webcrack/REstringer rewrites of this module were not used: they read
// e.delegate twice and replace Symbol.iterator with a fresh Symbol.
type liveRegenCore struct {
	r        *LiveCoreRealm
	sentinel LiveValue // v: ContinueSentinel
	d        LiveValue // Generator
	context  *LiveFunction
}

func (c *liveRegenCore) key(s string) LiveValue { return LivePrimitive(String(s)) }
func (c *liveRegenCore) get(o LiveValue, k string) (LiveValue, error) {
	return c.r.GetProperty(o, c.key(k))
}
func (c *liveRegenCore) set(o LiveValue, k string, v LiveValue) error {
	if o.Object == nil {
		return c.r.Coercion.typeError("Cannot create property '" + k + "' on primitive")
	}
	return c.r.strictSet(o.Object, c.key(k), v)
}
func (c *liveRegenCore) call(o LiveValue, name string, args ...LiveValue) (LiveValue, error) {
	f, err := c.get(o, name)
	if err != nil {
		return LiveValue{}, err
	}
	if !liveIsCallable(f) {
		return LiveValue{}, c.r.Coercion.typeError(name + " is not a function")
	}
	return liveInvoke(f, o, args)
}

// literal creates an object literal with data properties in source order.
func (c *liveRegenCore) literal(fields ...any) (LiveValue, error) {
	o, err := NewLiveOrdinaryObject(LiveValue{Object: c.r.ObjectPrototype}, c.r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	for i := 0; i < len(fields); i += 2 {
		if _, err = o.DefineOwnProperty(c.key(fields[i].(string)), LiveProperty{Value: fields[i+1].(LiveValue), Writable: true, Enumerable: true, Configurable: true}); err != nil {
			return LiveValue{}, err
		}
	}
	return LiveValue{Object: o}, nil
}
func (c *liveRegenCore) str(v LiveValue, s string) bool {
	return v.Object == nil && v.Symbol == nil && v.Primitive.Kind == KindString && v.Primitive.Str == s
}
func (c *liveRegenCore) hasOwn(o LiveValue, k string) (bool, error) {
	obj, err := c.r.ToObject(o)
	if err != nil {
		return false, err
	}
	owner, ok := obj.Object.(LiveOwnPropertyObject)
	if !ok {
		return false, fmt.Errorf("hasOwnProperty requires own-property host")
	}
	_, found, err := owner.OwnProperty(c.key(k))
	return found, err
}
func (c *liveRegenCore) compare(op string, a, b LiveValue) (bool, error) {
	v, err := c.r.Coercion.Binary(op, a, b)
	return liveTruthy(v), err
}
func (c *liveRegenCore) errorValue(err error) (LiveValue, error) {
	var th *LiveThrown
	if !asLiveThrown(err, &th) {
		return LiveValue{}, err
	}
	return th.Value, nil
}
func (c *liveRegenCore) plainError(message string) error {
	return c.r.exception(c.r.ErrorPrototype, message)
}
func (c *liveRegenCore) throw(v LiveValue) error { return &LiveThrown{Value: v} }

// f(t,r,e): try{return {type:"normal",arg:t.call(r,e)}}catch(t){...}
func (c *liveRegenCore) tryCatch(fn, self, arg LiveValue) (string, LiveValue, error) {
	v, err := c.call(fn, "call", self, arg)
	if err != nil {
		var th *LiveThrown
		if !asLiveThrown(err, &th) {
			return "", LiveValue{}, err
		}
		return "throw", th.Value, nil
	}
	return "normal", v, nil
}

// k(t): var r=t.completion||{};r.type="normal",delete r.arg,t.completion=r
func (c *liveRegenCore) resetTryEntry(entry LiveValue) error {
	r, err := c.get(entry, "completion")
	if err != nil {
		return err
	}
	if !liveTruthy(r) {
		if r, err = c.literal(); err != nil {
			return err
		}
	}
	if err = c.set(r, "type", c.key("normal")); err != nil {
		return err
	}
	if r.Object == nil {
		return c.r.Coercion.typeError("Cannot delete property of primitive")
	}
	deleter, isDeleter := r.Object.(interface {
		Delete(LiveValue) (bool, error)
	})
	if !isDeleter {
		return fmt.Errorf("delete requires property storage")
	}
	ok, err := deleter.Delete(c.key("arg"))
	if err != nil {
		return err
	}
	if !ok {
		return c.r.Coercion.typeError("Cannot delete property 'arg'")
	}
	return c.set(entry, "completion", r)
}

func (c *liveRegenCore) native(name string, length float64, body func(LiveValue, []LiveValue) (LiveValue, error)) (LiveValue, error) {
	f, err := NewLiveFunction(c.r.Functions, LiveFunctionOptions{Name: name, Length: length, Constructor: true, Strict: true}, body)
	return LiveValue{Object: f}, err
}

// installContext defines G and G.prototype exactly as the original literal.
func (c *liveRegenCore) installContext() error {
	undefined := LivePrimitive(Undefined())
	k, err := c.native("k", 1, func(_ LiveValue, a []LiveValue) (LiveValue, error) {
		return undefined, c.resetTryEntry(liveArgument(a, 0))
	})
	if err != nil {
		return err
	}
	// j(t): var r={tryLoc:t[0]};1 in t&&(r.catchLoc=t[1]),2 in t&&(...),this.tryEntries.push(r)
	j, err := c.native("j", 1, func(this LiveValue, a []LiveValue) (LiveValue, error) {
		t := liveArgument(a, 0)
		loc, err := c.r.GetProperty(t, c.key("0"))
		if err != nil {
			return LiveValue{}, err
		}
		entry, err := c.literal("tryLoc", loc)
		if err != nil {
			return LiveValue{}, err
		}
		if t.Object == nil {
			return LiveValue{}, c.r.Coercion.typeError("Cannot use in operator on primitive")
		}
		for _, item := range []struct {
			index string
			props []string
			first int
		}{{"1", []string{"catchLoc"}, 1}, {"2", []string{"finallyLoc", "afterLoc"}, 2}} {
			has, err := t.Object.Has(c.key(item.index))
			if err != nil {
				return LiveValue{}, err
			}
			if !has {
				continue
			}
			for i, p := range item.props {
				v, err := c.r.GetProperty(t, c.key(fmt.Sprint(item.first+i)))
				if err != nil {
					return LiveValue{}, err
				}
				if err = c.set(entry, p, v); err != nil {
					return LiveValue{}, err
				}
			}
		}
		entries, err := c.get(this, "tryEntries")
		if err != nil {
			return LiveValue{}, err
		}
		_, err = c.call(entries, "push", entry)
		return undefined, err
	})
	if err != nil {
		return err
	}
	proto, err := NewLiveOrdinaryObject(LiveValue{Object: c.r.ObjectPrototype}, c.r.Coercion)
	if err != nil {
		return err
	}
	G, err := NewLiveFunction(c.r.Functions, LiveFunctionOptions{Name: "G", Length: 1, Constructor: true, Strict: true}, func(this LiveValue, a []LiveValue) (LiveValue, error) {
		root, err := c.literal("tryLoc", c.key("root"))
		if err != nil {
			return LiveValue{}, err
		}
		list, err := c.r.newArray([]LiveValue{root})
		if err != nil {
			return LiveValue{}, err
		}
		if err = c.set(this, "tryEntries", list); err != nil {
			return LiveValue{}, err
		}
		if _, err = c.call(liveArgument(a, 0), "forEach", j, this); err != nil {
			return LiveValue{}, err
		}
		_, err = c.call(this, "reset", LivePrimitive(Bool(true)))
		return undefined, err
	})
	if err != nil {
		return err
	}
	c.context = G
	thisLen := func(this LiveValue) (LiveValue, float64, error) {
		entries, err := c.get(this, "tryEntries")
		if err != nil {
			return LiveValue{}, 0, err
		}
		l, err := c.get(entries, "length")
		if err != nil {
			return LiveValue{}, 0, err
		}
		n, err := c.r.Coercion.Binary("-", l, LivePrimitive(Number(1)))
		if err != nil {
			return LiveValue{}, 0, err
		}
		return entries, n.Primitive.Num, nil
	}
	entryAt := func(entries LiveValue, i float64) (LiveValue, error) {
		return c.r.GetProperty(entries, LivePrimitive(Number(i)))
	}
	methods := []struct {
		name   string
		length float64
		body   func(LiveValue, []LiveValue) (LiveValue, error)
	}{
		{"reset", 1, func(this LiveValue, a []LiveValue) (LiveValue, error) {
			for _, p := range []struct {
				k string
				v LiveValue
			}{{"prev", LivePrimitive(Number(0))}, {"next", LivePrimitive(Number(0))}} {
				if err := c.set(this, p.k, p.v); err != nil {
					return LiveValue{}, err
				}
			}
			if err := c.set(this, "_sent", undefined); err != nil {
				return LiveValue{}, err
			}
			if err := c.set(this, "sent", undefined); err != nil {
				return LiveValue{}, err
			}
			for _, p := range []struct {
				k string
				v LiveValue
			}{{"done", LivePrimitive(Bool(false))}, {"delegate", LivePrimitive(Null())}, {"method", c.key("next")}, {"arg", undefined}} {
				if err := c.set(this, p.k, p.v); err != nil {
					return LiveValue{}, err
				}
			}
			entries, err := c.get(this, "tryEntries")
			if err != nil {
				return LiveValue{}, err
			}
			if _, err = c.call(entries, "forEach", k); err != nil {
				return LiveValue{}, err
			}
			if !liveTruthy(liveArgument(a, 0)) {
				return LiveValue{}, fmt.Errorf("regenerator reset(false) temp clearing is not established")
			}
			return undefined, nil
		}},
		{"stop", 0, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
			if err := c.set(this, "done", LivePrimitive(Bool(true))); err != nil {
				return LiveValue{}, err
			}
			entries, err := c.get(this, "tryEntries")
			if err != nil {
				return LiveValue{}, err
			}
			first, err := entryAt(entries, 0)
			if err != nil {
				return LiveValue{}, err
			}
			t, err := c.get(first, "completion")
			if err != nil {
				return LiveValue{}, err
			}
			typ, err := c.get(t, "type")
			if err != nil {
				return LiveValue{}, err
			}
			if c.str(typ, "throw") {
				arg, err := c.get(t, "arg")
				if err != nil {
					return LiveValue{}, err
				}
				return LiveValue{}, c.throw(arg)
			}
			return c.get(this, "rval")
		}},
		{"dispatchException", 1, func(this LiveValue, a []LiveValue) (LiveValue, error) {
			r := liveArgument(a, 0)
			done, err := c.get(this, "done")
			if err != nil {
				return LiveValue{}, err
			}
			if liveTruthy(done) {
				return LiveValue{}, c.throw(r)
			}
			var completion LiveValue
			o := func(n LiveValue, caught bool) (LiveValue, error) {
				if err := c.set(completion, "type", c.key("throw")); err != nil {
					return LiveValue{}, err
				}
				if err := c.set(completion, "arg", r); err != nil {
					return LiveValue{}, err
				}
				if err := c.set(this, "next", n); err != nil {
					return LiveValue{}, err
				}
				if caught {
					if err := c.set(this, "method", c.key("next")); err != nil {
						return LiveValue{}, err
					}
					if err := c.set(this, "arg", undefined); err != nil {
						return LiveValue{}, err
					}
				}
				return LivePrimitive(Bool(caught)), nil
			}
			entries, last, err := thisLen(this)
			if err != nil {
				return LiveValue{}, err
			}
			for i := last; i >= 0; i-- {
				entry, err := entryAt(entries, i)
				if err != nil {
					return LiveValue{}, err
				}
				if completion, err = c.get(entry, "completion"); err != nil {
					return LiveValue{}, err
				}
				tryLoc, err := c.get(entry, "tryLoc")
				if err != nil {
					return LiveValue{}, err
				}
				if c.str(tryLoc, "root") {
					return o(c.key("end"), false)
				}
				if tryLoc, err = c.get(entry, "tryLoc"); err != nil {
					return LiveValue{}, err
				}
				prev, err := c.get(this, "prev")
				if err != nil {
					return LiveValue{}, err
				}
				le, err := c.compare("<=", tryLoc, prev)
				if err != nil {
					return LiveValue{}, err
				}
				if !le {
					continue
				}
				hasCatch, err := c.hasOwn(entry, "catchLoc")
				if err != nil {
					return LiveValue{}, err
				}
				hasFinally, err := c.hasOwn(entry, "finallyLoc")
				if err != nil {
					return LiveValue{}, err
				}
				before := func(name string) (bool, LiveValue, error) {
					prev, err := c.get(this, "prev")
					if err != nil {
						return false, LiveValue{}, err
					}
					loc, err := c.get(entry, name)
					if err != nil {
						return false, LiveValue{}, err
					}
					lt, err := c.compare("<", prev, loc)
					if err != nil || !lt {
						return false, LiveValue{}, err
					}
					loc, err = c.get(entry, name)
					return true, loc, err
				}
				switch {
				case hasCatch && hasFinally:
					if ok, loc, err := before("catchLoc"); err != nil || ok {
						if err != nil {
							return LiveValue{}, err
						}
						return o(loc, true)
					}
					if ok, loc, err := before("finallyLoc"); err != nil || ok {
						if err != nil {
							return LiveValue{}, err
						}
						return o(loc, false)
					}
				case hasCatch:
					if ok, loc, err := before("catchLoc"); err != nil || ok {
						if err != nil {
							return LiveValue{}, err
						}
						return o(loc, true)
					}
				default:
					if !hasFinally {
						return LiveValue{}, c.plainError("try statement without catch or finally")
					}
					if ok, loc, err := before("finallyLoc"); err != nil || ok {
						if err != nil {
							return LiveValue{}, err
						}
						return o(loc, false)
					}
				}
			}
			return undefined, nil
		}},
		{"abrupt", 2, func(this LiveValue, a []LiveValue) (LiveValue, error) {
			t, r := liveArgument(a, 0), liveArgument(a, 1)
			entries, last, err := thisLen(this)
			if err != nil {
				return LiveValue{}, err
			}
			var found LiveValue
			has := false
			for e := last; e >= 0; e-- {
				o, err := entryAt(entries, e)
				if err != nil {
					return LiveValue{}, err
				}
				tryLoc, err := c.get(o, "tryLoc")
				if err != nil {
					return LiveValue{}, err
				}
				prev, err := c.get(this, "prev")
				if err != nil {
					return LiveValue{}, err
				}
				if le, err := c.compare("<=", tryLoc, prev); err != nil || !le {
					if err != nil {
						return LiveValue{}, err
					}
					continue
				}
				if hf, err := c.hasOwn(o, "finallyLoc"); err != nil || !hf {
					if err != nil {
						return LiveValue{}, err
					}
					continue
				}
				prev, err = c.get(this, "prev")
				if err != nil {
					return LiveValue{}, err
				}
				fl, err := c.get(o, "finallyLoc")
				if err != nil {
					return LiveValue{}, err
				}
				if lt, err := c.compare("<", prev, fl); err != nil || !lt {
					if err != nil {
						return LiveValue{}, err
					}
					continue
				}
				found, has = o, true
				break
			}
			if has && (c.str(t, "break") || c.str(t, "continue")) {
				tl, err := c.get(found, "tryLoc")
				if err != nil {
					return LiveValue{}, err
				}
				le, err := c.compare("<=", tl, r)
				if err != nil {
					return LiveValue{}, err
				}
				if le {
					fl, err := c.get(found, "finallyLoc")
					if err != nil {
						return LiveValue{}, err
					}
					if le2, err := c.compare("<=", r, fl); err != nil {
						return LiveValue{}, err
					} else if le2 {
						has = false
					}
				}
			}
			var record LiveValue
			if has {
				if record, err = c.get(found, "completion"); err != nil {
					return LiveValue{}, err
				}
			} else if record, err = c.literal(); err != nil {
				return LiveValue{}, err
			}
			if err = c.set(record, "type", t); err != nil {
				return LiveValue{}, err
			}
			if err = c.set(record, "arg", r); err != nil {
				return LiveValue{}, err
			}
			if has {
				if err = c.set(this, "method", c.key("next")); err != nil {
					return LiveValue{}, err
				}
				fl, err := c.get(found, "finallyLoc")
				if err != nil {
					return LiveValue{}, err
				}
				if err = c.set(this, "next", fl); err != nil {
					return LiveValue{}, err
				}
				return c.sentinel, nil
			}
			return c.call(this, "complete", record)
		}},
		{"complete", 2, func(this LiveValue, a []LiveValue) (LiveValue, error) {
			t, r := liveArgument(a, 0), liveArgument(a, 1)
			typ, err := c.get(t, "type")
			if err != nil {
				return LiveValue{}, err
			}
			if c.str(typ, "throw") {
				arg, err := c.get(t, "arg")
				if err != nil {
					return LiveValue{}, err
				}
				return LiveValue{}, c.throw(arg)
			}
			if typ, err = c.get(t, "type"); err != nil {
				return LiveValue{}, err
			}
			isBreak := c.str(typ, "break")
			if !isBreak {
				if typ, err = c.get(t, "type"); err != nil {
					return LiveValue{}, err
				}
			}
			switch {
			case isBreak || c.str(typ, "continue"):
				arg, err := c.get(t, "arg")
				if err != nil {
					return LiveValue{}, err
				}
				if err = c.set(this, "next", arg); err != nil {
					return LiveValue{}, err
				}
				return c.sentinel, nil
			}
			if typ, err = c.get(t, "type"); err != nil {
				return LiveValue{}, err
			}
			if c.str(typ, "return") {
				arg, err := c.get(t, "arg")
				if err != nil {
					return LiveValue{}, err
				}
				if err = c.set(this, "arg", arg); err != nil {
					return LiveValue{}, err
				}
				if err = c.set(this, "rval", arg); err != nil {
					return LiveValue{}, err
				}
				if err = c.set(this, "method", c.key("return")); err != nil {
					return LiveValue{}, err
				}
				if err = c.set(this, "next", c.key("end")); err != nil {
					return LiveValue{}, err
				}
				return c.sentinel, nil
			}
			if typ, err = c.get(t, "type"); err != nil {
				return LiveValue{}, err
			}
			if c.str(typ, "normal") && liveTruthy(r) {
				if err = c.set(this, "next", r); err != nil {
					return LiveValue{}, err
				}
			}
			return c.sentinel, nil
		}},
		{"finish", 1, func(this LiveValue, a []LiveValue) (LiveValue, error) {
			t := liveArgument(a, 0)
			entries, last, err := thisLen(this)
			if err != nil {
				return LiveValue{}, err
			}
			for i := last; i >= 0; i-- {
				e, err := entryAt(entries, i)
				if err != nil {
					return LiveValue{}, err
				}
				fl, err := c.get(e, "finallyLoc")
				if err != nil {
					return LiveValue{}, err
				}
				if same, err := liveStrictEqual(fl, t); err != nil {
					return LiveValue{}, err
				} else if !same {
					continue
				}
				comp, err := c.get(e, "completion")
				if err != nil {
					return LiveValue{}, err
				}
				after, err := c.get(e, "afterLoc")
				if err != nil {
					return LiveValue{}, err
				}
				if _, err = c.call(this, "complete", comp, after); err != nil {
					return LiveValue{}, err
				}
				if err = c.resetTryEntry(e); err != nil {
					return LiveValue{}, err
				}
				return c.sentinel, nil
			}
			return undefined, nil
		}},
		{"catch", 1, func(this LiveValue, a []LiveValue) (LiveValue, error) {
			t := liveArgument(a, 0)
			entries, last, err := thisLen(this)
			if err != nil {
				return LiveValue{}, err
			}
			for i := last; i >= 0; i-- {
				e, err := entryAt(entries, i)
				if err != nil {
					return LiveValue{}, err
				}
				tl, err := c.get(e, "tryLoc")
				if err != nil {
					return LiveValue{}, err
				}
				if same, err := liveStrictEqual(tl, t); err != nil {
					return LiveValue{}, err
				} else if !same {
					continue
				}
				n, err := c.get(e, "completion")
				if err != nil {
					return LiveValue{}, err
				}
				typ, err := c.get(n, "type")
				if err != nil {
					return LiveValue{}, err
				}
				o := undefined
				if c.str(typ, "throw") {
					if o, err = c.get(n, "arg"); err != nil {
						return LiveValue{}, err
					}
					if err = c.resetTryEntry(e); err != nil {
						return LiveValue{}, err
					}
				}
				return o, nil
			}
			return LiveValue{}, c.plainError("illegal catch attempt")
		}},
		// delegateYield(iterable, resultName, nextLoc): record the delegation
		// and return the sentinel so _invoke's loop hands the next turn to the
		// inner iterator. `arg` is cleared only for a "next" method, exactly as
		// the bundled text does.
		{"delegateYield", 3, func(this LiveValue, a []LiveValue) (LiveValue, error) {
			iterator, err := c.values(LiveValue{}, []LiveValue{liveArgument(a, 0)})
			if err != nil {
				return LiveValue{}, err
			}
			delegate, err := c.literal(
				"iterator", iterator,
				"resultName", liveArgument(a, 1),
				"nextLoc", liveArgument(a, 2))
			if err != nil {
				return LiveValue{}, err
			}
			if err = c.set(this, "delegate", delegate); err != nil {
				return LiveValue{}, err
			}
			method, err := c.get(this, "method")
			if err != nil {
				return LiveValue{}, err
			}
			if c.str(method, "next") {
				if err = c.set(this, "arg", LivePrimitive(Undefined())); err != nil {
					return LiveValue{}, err
				}
			}
			return c.sentinel, nil
		}},
	}
	if _, err = proto.DefineOwnProperty(c.key("constructor"), LiveProperty{Value: LiveValue{Object: G}, Writable: true, Enumerable: true, Configurable: true}); err != nil {
		return err
	}
	for _, m := range methods {
		f, err := c.native(m.name, m.length, m.body)
		if err != nil {
			return err
		}
		if _, err = proto.DefineOwnProperty(c.key(m.name), LiveProperty{Value: f, Writable: true, Enumerable: true, Configurable: true}); err != nil {
			return err
		}
	}
	return c.set(LiveValue{Object: G}, "prototype", LiveValue{Object: proto})
}

// wrap is h(t,r,e,n).
func (c *liveRegenCore) wrap(_ LiveValue, a []LiveValue) (LiveValue, error) {
	inner, outer, self, locs := liveArgument(a, 0), liveArgument(a, 1), liveArgument(a, 2), liveArgument(a, 3)
	o := c.d
	if liveTruthy(outer) {
		p, err := c.get(outer, "prototype")
		if err != nil {
			return LiveValue{}, err
		}
		ok, err := LiveInstanceOf(p, c.d)
		if err != nil {
			return LiveValue{}, err
		}
		if ok {
			o = outer
		}
	}
	proto, err := c.get(o, "prototype")
	if err != nil {
		return LiveValue{}, err
	}
	// Object.create is a global lookup at call time in the original.
	objectCtor, err := c.r.Global.Get(c.key("Object"))
	if err != nil {
		return LiveValue{}, err
	}
	gen, err := c.call(objectCtor, "create", proto)
	if err != nil {
		return LiveValue{}, err
	}
	if !liveTruthy(locs) {
		if locs, err = c.r.newArray(nil); err != nil {
			return LiveValue{}, err
		}
	}
	ctx, err := c.context.Construct([]LiveValue{locs})
	if err != nil {
		return LiveValue{}, err
	}
	invoke, err := c.makeInvoke(inner, self, ctx)
	if err != nil {
		return LiveValue{}, err
	}
	if err = c.set(gen, "_invoke", invoke); err != nil {
		return LiveValue{}, err
	}
	return gen, nil
}

// LiveRegeneratorTrace turns on a record of every generator resume.
//
// Built for one question that elimination left standing: the /tl envelope is an
// async generator suspended at a yield that nothing resumes, while every
// promise settles, every host handler the program installed is invoked and
// every host call is answered (remaining.md §7t.6). Either the program never
// asks for the next turn, or our port loses the request — and those two look
// identical from outside. This records the asking.
//
// Off by default and read through LiveRegeneratorResumeLog, so a normal run
// carries no cost and the slice cannot grow unbounded unnoticed.
var LiveRegeneratorTrace bool

// liveRegeneratorResumes holds one line per resume while tracing.
var liveRegeneratorResumes []string

// LiveRegeneratorResumeLog returns the recorded resumes.
func LiveRegeneratorResumeLog() []string { return liveRegeneratorResumes }

// ResetLiveRegeneratorResumeLog clears the log between runs.
func ResetLiveRegeneratorResumeLog() { liveRegeneratorResumes = nil }

func (c *liveRegenCore) makeInvoke(t, r, e LiveValue) (LiveValue, error) {
	state := "suspendedStart"
	return c.native("", 2, func(_ LiveValue, a []LiveValue) (LiveValue, error) {
		o, i := liveArgument(a, 0), liveArgument(a, 1)
		if LiveRegeneratorTrace {
			// The context object's identity names the generator, and the state
			// BEFORE the turn is what distinguishes "never asked again" from
			// "asked and lost".
			method := "?"
			if o.Object == nil && o.Primitive.Kind == KindString {
				method = o.Primitive.Str
			}
			entry := fmt.Sprintf("enter gen=%p method=%s state=%s", e.Object, method, state)
			liveRegeneratorResumes = append(liveRegeneratorResumes, entry)
			defer func() {
				liveRegeneratorResumes = append(liveRegeneratorResumes,
					fmt.Sprintf("leave gen=%p state=%s", e.Object, state))
			}()
		}
		if state == "executing" {
			return LiveValue{}, c.plainError("Generator is already running")
		}
		if state == "completed" {
			if c.str(o, "throw") {
				return LiveValue{}, c.throw(i)
			}
			return c.literal("value", LivePrimitive(Undefined()), "done", LivePrimitive(Bool(true)))
		}
		if err := c.set(e, "method", o); err != nil {
			return LiveValue{}, err
		}
		if err := c.set(e, "arg", i); err != nil {
			return LiveValue{}, err
		}
		for {
			delegate, err := c.get(e, "delegate")
			if err != nil {
				return LiveValue{}, err
			}
			if liveTruthy(delegate) {
				outcome, err := c.maybeInvokeDelegate(delegate, e)
				if err != nil {
					return LiveValue{}, err
				}
				if liveTruthy(outcome) {
					if outcome.Object == c.sentinel.Object && c.sentinel.Object != nil {
						continue
					}
					return outcome, nil
				}
			}
			method, err := c.get(e, "method")
			if err != nil {
				return LiveValue{}, err
			}
			if c.str(method, "next") {
				arg, err := c.get(e, "arg")
				if err != nil {
					return LiveValue{}, err
				}
				if err = c.set(e, "_sent", arg); err != nil {
					return LiveValue{}, err
				}
				if err = c.set(e, "sent", arg); err != nil {
					return LiveValue{}, err
				}
			} else {
				if method, err = c.get(e, "method"); err != nil {
					return LiveValue{}, err
				}
				if c.str(method, "throw") {
					if state == "suspendedStart" {
						state = "completed"
						arg, err := c.get(e, "arg")
						if err != nil {
							return LiveValue{}, err
						}
						return LiveValue{}, c.throw(arg)
					}
					arg, err := c.get(e, "arg")
					if err != nil {
						return LiveValue{}, err
					}
					if _, err = c.call(e, "dispatchException", arg); err != nil {
						return LiveValue{}, err
					}
				} else {
					if method, err = c.get(e, "method"); err != nil {
						return LiveValue{}, err
					}
					if c.str(method, "return") {
						arg, err := c.get(e, "arg")
						if err != nil {
							return LiveValue{}, err
						}
						if _, err = c.call(e, "abrupt", c.key("return"), arg); err != nil {
							return LiveValue{}, err
						}
					}
				}
			}
			state = "executing"
			typ, arg, err := c.tryCatch(t, r, e)
			if err != nil {
				return LiveValue{}, err
			}
			if typ == "normal" {
				done, err := c.get(e, "done")
				if err != nil {
					return LiveValue{}, err
				}
				if liveTruthy(done) {
					state = "completed"
				} else {
					state = "suspendedYield"
				}
				if arg.Object != nil && arg.Object == c.sentinel.Object {
					continue
				}
				if done, err = c.get(e, "done"); err != nil {
					return LiveValue{}, err
				}
				return c.literal("value", arg, "done", done)
			}
			state = "completed"
			if err = c.set(e, "method", c.key("throw")); err != nil {
				return LiveValue{}, err
			}
			if err = c.set(e, "arg", arg); err != nil {
				return LiveValue{}, err
			}
		}
	})
}

// doneResult is regenerator's `{value: undefined, done: true}` factory.
func (c *liveRegenCore) doneResult() (LiveValue, error) {
	return c.literal("value", LivePrimitive(Undefined()), "done", LivePrimitive(Bool(true)))
}

// values is regenerator's values(t), the iterator a `yield*` delegates to.
// Ported from the bundled text, in its order: Symbol.iterator first, then an
// object that is already an iterator, then an array-like walked by index, and
// otherwise a done-only iterator — it never throws for a non-iterable, which is
// why the bundled runtime can delegate to anything.
func (c *liveRegenCore) values(_ LiveValue, a []LiveValue) (LiveValue, error) {
	iterable := liveArgument(a, 0)
	if liveTruthy(iterable) {
		method, err := c.r.GetProperty(iterable, LiveIteratorKey())
		if err != nil {
			return LiveValue{}, err
		}
		if liveIsCallable(method) {
			return liveInvoke(method, iterable, nil)
		}
		next, err := c.get(iterable, "next")
		if err != nil {
			return LiveValue{}, err
		}
		if liveIsCallable(next) {
			return iterable, nil
		}
		length, err := c.get(iterable, "length")
		if err != nil {
			return LiveValue{}, err
		}
		count, err := c.r.Coercion.ToNumber(length)
		if err != nil {
			return LiveValue{}, err
		}
		// `!isNaN(t.length)` in the original: a NaN length falls through to the
		// done-only iterator rather than being treated as zero.
		if count == count {
			index := -1
			iterator, err := NewLiveOrdinaryObject(LiveValue{Object: c.r.ObjectPrototype}, c.r.Coercion)
			if err != nil {
				return LiveValue{}, err
			}
			next, err := c.native("next", 0, func(LiveValue, []LiveValue) (LiveValue, error) {
				for index++; float64(index) < count; index++ {
					present, err := c.hasOwn(iterable, fmt.Sprint(index))
					if err != nil {
						return LiveValue{}, err
					}
					if !present {
						continue
					}
					value, err := c.get(iterable, fmt.Sprint(index))
					if err != nil {
						return LiveValue{}, err
					}
					return c.literal("value", value, "done", LivePrimitive(Bool(false)))
				}
				// The original parks the index at length so a further next()
				// keeps reporting done.
				index = int(count)
				return c.doneResult()
			})
			if err != nil {
				return LiveValue{}, err
			}
			if _, err = iterator.DefineOwnProperty(c.key("next"), LiveProperty{
				Value: next, Writable: true, Enumerable: true, Configurable: true}); err != nil {
				return LiveValue{}, err
			}
			return LiveValue{Object: iterator}, nil
		}
	}
	iterator, err := NewLiveOrdinaryObject(LiveValue{Object: c.r.ObjectPrototype}, c.r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	next, err := c.native("next", 0, func(LiveValue, []LiveValue) (LiveValue, error) {
		return c.doneResult()
	})
	if err != nil {
		return LiveValue{}, err
	}
	if _, err = iterator.DefineOwnProperty(c.key("next"), LiveProperty{
		Value: next, Writable: true, Enumerable: true, Configurable: true}); err != nil {
		return LiveValue{}, err
	}
	return LiveValue{Object: iterator}, nil
}

// maybeInvokeDelegate is the bundled runtime's delegate step, run once per
// _invoke loop turn while context.delegate is set. It returns the sentinel to
// continue the loop, or an iterator result to hand to the caller.
func (c *liveRegenCore) maybeInvokeDelegate(delegate, context LiveValue) (LiveValue, error) {
	methodName, err := c.get(context, "method")
	if err != nil {
		return LiveValue{}, err
	}
	name := ""
	if methodName.Object == nil && methodName.Symbol == nil &&
		methodName.Primitive.Kind == KindString {
		name = methodName.Primitive.Str
	}
	iterator, err := c.get(delegate, "iterator")
	if err != nil {
		return LiveValue{}, err
	}
	method, err := c.r.GetProperty(iterator, c.key(name))
	if err != nil {
		return LiveValue{}, err
	}
	if method.Object == nil && method.Symbol == nil &&
		method.Primitive.Kind == KindUndefined {
		if err = c.set(context, "delegate", LivePrimitive(Null())); err != nil {
			return LiveValue{}, err
		}
		if name == "throw" {
			ret, err := c.get(iterator, "return")
			if err != nil {
				return LiveValue{}, err
			}
			if liveTruthy(ret) {
				if err = c.set(context, "method", c.key("return")); err != nil {
					return LiveValue{}, err
				}
				if err = c.set(context, "arg", LivePrimitive(Undefined())); err != nil {
					return LiveValue{}, err
				}
				if _, err = c.maybeInvokeDelegate(delegate, context); err != nil {
					return LiveValue{}, err
				}
				again, err := c.get(context, "method")
				if err != nil {
					return LiveValue{}, err
				}
				if c.str(again, "throw") {
					return c.sentinel, nil
				}
			}
			if err = c.set(context, "method", c.key("throw")); err != nil {
				return LiveValue{}, err
			}
			reason, err := c.errorValue(c.r.Coercion.typeError(
				"The iterator does not provide a '" + name + "' method"))
			if err != nil {
				return LiveValue{}, err
			}
			if err = c.set(context, "arg", reason); err != nil {
				return LiveValue{}, err
			}
		}
		return c.sentinel, nil
	}
	arg, err := c.get(context, "arg")
	if err != nil {
		return LiveValue{}, err
	}
	kind, record, err := c.tryCatch(method, iterator, arg)
	if err != nil {
		return LiveValue{}, err
	}
	if kind == "throw" {
		if err = c.set(context, "method", c.key("throw")); err != nil {
			return LiveValue{}, err
		}
		if err = c.set(context, "arg", record); err != nil {
			return LiveValue{}, err
		}
		if err = c.set(context, "delegate", LivePrimitive(Null())); err != nil {
			return LiveValue{}, err
		}
		return c.sentinel, nil
	}
	if !liveTruthy(record) {
		if err = c.set(context, "method", c.key("throw")); err != nil {
			return LiveValue{}, err
		}
		reason, err := c.errorValue(c.r.Coercion.typeError("iterator result is not an object"))
		if err != nil {
			return LiveValue{}, err
		}
		if err = c.set(context, "arg", reason); err != nil {
			return LiveValue{}, err
		}
		if err = c.set(context, "delegate", LivePrimitive(Null())); err != nil {
			return LiveValue{}, err
		}
		return c.sentinel, nil
	}
	done, err := c.get(record, "done")
	if err != nil {
		return LiveValue{}, err
	}
	if !liveTruthy(done) {
		// Still producing: the inner result goes straight to the caller, and
		// the delegate stays in place for the next turn.
		return record, nil
	}
	value, err := c.get(record, "value")
	if err != nil {
		return LiveValue{}, err
	}
	resultName, err := c.get(delegate, "resultName")
	if err != nil {
		return LiveValue{}, err
	}
	name2 := ""
	if resultName.Object == nil && resultName.Symbol == nil &&
		resultName.Primitive.Kind == KindString {
		name2 = resultName.Primitive.Str
	}
	if err = c.set(context, name2, value); err != nil {
		return LiveValue{}, err
	}
	nextLoc, err := c.get(delegate, "nextLoc")
	if err != nil {
		return LiveValue{}, err
	}
	if err = c.set(context, "next", nextLoc); err != nil {
		return LiveValue{}, err
	}
	current, err := c.get(context, "method")
	if err != nil {
		return LiveValue{}, err
	}
	if !c.str(current, "return") {
		if err = c.set(context, "method", c.key("next")); err != nil {
			return LiveValue{}, err
		}
		if err = c.set(context, "arg", LivePrimitive(Undefined())); err != nil {
			return LiveValue{}, err
		}
	}
	if err = c.set(context, "delegate", LivePrimitive(Null())); err != nil {
		return LiveValue{}, err
	}
	return c.sentinel, nil
}
