package vm

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

func asLiveThrown(err error, target **LiveThrown) bool { return errors.As(err, target) }

// LivePromise ports the synchronously observable Promise semantics observed
// identically in Node, goja and Frida QJS (evidence/2026-10-17/promise/original/):
// construction, executor invocation, resolving functions (including the
// synchronous then lookup) and rejection on executor throw. Reaction and
// thenable jobs are queued on the realm, never run implicitly; the original
// bootstrap oracle reports before its microtask queue drains. Draining the
// queue, then/catch/finally and the static combinators are explicit Go
// boundaries until their semantics are observed.
type LivePromise struct {
	*LiveOrdinaryObject
	State            string // "pending", "fulfilled", "rejected"
	Result           LiveValue
	FulfillReactions []LivePromiseReaction
	RejectReactions  []LivePromiseReaction
}

// LiveObservePromiseCreate, when set, is called with every promise a realm
// creates. ObservePromise reports promise events as STRINGS, which is right for
// a log but useless to a diagnostic that needs to inspect or settle the promise
// itself. This hook hands over the object.
//
// It is diagnostic-only: nothing in the library reads it, and the live run sets
// it just to answer "is this one pending promise the only thing standing
// between the collector and the send".
var LiveObservePromiseCreate func(*LivePromise)

// newLivePromiseRecorded is the single construction point for a pending
// promise, so the hook above cannot miss one.
func newLivePromiseRecorded(object *LiveOrdinaryObject) *LivePromise {
	p := &LivePromise{LiveOrdinaryObject: object, State: "pending"}
	if LiveObservePromiseCreate != nil {
		LiveObservePromiseCreate(p)
	}
	return p
}

// LivePromiseJob is a queued HostEnqueuePromiseJob entry.
type LivePromiseJob struct {
	Kind     string // "thenable" or "reaction"
	Promise  *LivePromise
	Value    LiveValue
	Then     LiveValue
	Reaction LivePromiseReaction
}

func (r *LiveCoreRealm) installPromise() error {
	key := func(s string) LiveValue { return LivePrimitive(String(s)) }
	proto, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		return err
	}
	r.PromisePrototype = proto
	promise, err := r.NativeFunction("Promise", 1, true, func(LiveValue, []LiveValue) (LiveValue, error) {
		return LiveValue{}, r.Coercion.typeError("Promise constructor cannot be invoked without 'new'")
	})
	if err != nil {
		return err
	}
	r.Promise = promise
	promise.construct = func(args []LiveValue) (LiveValue, error) {
		executor := liveArgument(args, 0)
		if !liveIsCallable(executor) {
			return LiveValue{}, r.Coercion.typeError("Promise resolver is not a function")
		}
		object, err := NewLiveOrdinaryObject(LiveValue{Object: proto}, r.Coercion)
		if err != nil {
			return LiveValue{}, err
		}
		p := newLivePromiseRecorded(object)
		r.notePromise(func() string { return "new:" + livePromiseID(p) })
		resolve, reject, err := r.promiseResolvingFunctions(p)
		if err != nil {
			return LiveValue{}, err
		}
		if _, err = liveInvoke(executor, LivePrimitive(Undefined()), []LiveValue{resolve, reject}); err != nil {
			var thrown *LiveThrown
			if !asLiveThrown(err, &thrown) {
				return LiveValue{}, err
			}
			if _, err = liveInvoke(reject, LivePrimitive(Undefined()), []LiveValue{thrown.Value}); err != nil {
				return LiveValue{}, err
			}
		}
		return LiveValue{Object: p}, nil
	}
	if _, err = promise.DefineOwnProperty(key("prototype"), LiveProperty{Value: LiveValue{Object: proto}}); err != nil {
		return err
	}
	if err = r.define(proto, "constructor", LiveValue{Object: promise}); err != nil {
		return err
	}
	then, err := r.NativeFunction("then", 2, false, r.promiseThen)
	if err != nil {
		return err
	}
	if err = r.define(proto, "then", LiveValue{Object: then}); err != nil {
		return err
	}
	// Promise.prototype.catch(f) = this.then(undefined, f).
	catch, err := r.NativeFunction("catch", 1, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
		return liveInvoke(LiveValue{Object: then}, this, []LiveValue{LivePrimitive(Undefined()), liveArgument(args, 0)})
	})
	if err != nil {
		return err
	}
	if err = r.define(proto, "catch", LiveValue{Object: catch}); err != nil {
		return err
	}
	// Promise.prototype.finally(f): with a non-callable f it degenerates to
	// this.then(f, f); the thenable-wrapping value/throw path for a callable f
	// is an explicit unimplemented boundary (not exercised by the SDK oracle,
	// which registers finally but never runs the job).
	finally, err := r.NativeFunction("finally", 1, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
		onFinally := liveArgument(args, 0)
		if liveIsCallable(onFinally) {
			return LiveValue{}, fmt.Errorf("Promise.prototype.finally callable thenable wrapping is not established")
		}
		return liveInvoke(LiveValue{Object: then}, this, []LiveValue{onFinally, onFinally})
	})
	if err != nil {
		return err
	}
	if err = r.define(proto, "finally", LiveValue{Object: finally}); err != nil {
		return err
	}
	// Every static is defined by installPromiseCombinators, in the own-name
	// order real Chrome 155 reports: all, allSettled, any, race, resolve,
	// reject, withResolvers, try. The order matters because the SDK reads
	// constructor own names, so a differently-ordered list is observable even
	// when every static is present.
	if err = r.installPromiseCombinators(); err != nil {
		return err
	}
	if _, err = proto.DefineOwnProperty(LiveToStringTagKey(), LiveProperty{Value: key("Promise"), Configurable: true}); err != nil {
		return err
	}
	return r.define(r.Global, "Promise", LiveValue{Object: promise})
}

// CreateResolvingFunctions with a shared alreadyResolved record.
func (r *LiveCoreRealm) promiseResolvingFunctions(p *LivePromise) (LiveValue, LiveValue, error) {
	resolved := false
	settle := func(state string, v LiveValue) {
		if p.State != "pending" {
			return
		}
		p.State, p.Result = state, v
		reactions := p.FulfillReactions
		if state == "rejected" {
			reactions = p.RejectReactions
		}
		r.notePromise(func() string {
			// The settled VALUE's shape is logged too. An await that resolves
			// `null` where Chrome resolves a value is how the live program's
			// `yyx.call(t0, null)` then reads `.length` of null
			// (remaining.md §2.31g); the id alone could not show that.
			// The value's shape goes BEFORE the id: the id stays the last
			// colon-separated field, which is the contract
			// livepromiseobserve_test.go reads.
			return "settle:" + state + ":reactions=" + strconv.Itoa(len(reactions)) +
				":value=" + liveDescribeSettled(v) + ":" + livePromiseID(p)
		})
		for _, reaction := range reactions {
			r.enqueuePromiseJob(LivePromiseJob{Kind: "reaction", Reaction: reaction, Value: v})
		}
		p.FulfillReactions, p.RejectReactions = nil, nil
	}
	resolve, err := r.NativeFunction("", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		undefined := LivePrimitive(Undefined())
		if resolved {
			return undefined, nil
		}
		resolved = true
		v := liveArgument(args, 0)
		if v.Object == LiveObject(p) {
			var thrown *LiveThrown
			if !asLiveThrown(r.Coercion.typeError("Chaining cycle detected for promise"), &thrown) {
				return LiveValue{}, fmt.Errorf("intrinsic TypeError unavailable")
			}
			settle("rejected", thrown.Value)
			return undefined, nil
		}
		if v.Object == nil {
			settle("fulfilled", v)
			return undefined, nil
		}
		then, err := v.Object.Get(LivePrimitive(String("then")))
		if err != nil {
			var thrown *LiveThrown
			if !asLiveThrown(err, &thrown) {
				return LiveValue{}, err
			}
			settle("rejected", thrown.Value)
			return undefined, nil
		}
		if !liveIsCallable(then) {
			settle("fulfilled", v)
			return undefined, nil
		}
		// Named, not just counted. Two thenable jobs and two never-settling
		// root promises matched exactly (remaining.md §2.30b), and a thenable
		// whose `then` never calls back is precisely how a promise stays
		// pending with nothing left on the job queue. The count alone could not
		// say which object it was.
		r.notePromise(func() string {
			return "enqueue:thenable:" + livePromiseID(p) + ":" + liveDescribeThenable(v, then)
		})
		r.enqueuePromiseJob(LivePromiseJob{Kind: "thenable", Promise: p, Value: v, Then: then})
		return undefined, nil
	})
	if err != nil {
		return LiveValue{}, LiveValue{}, err
	}
	reject, err := r.NativeFunction("", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		if !resolved {
			resolved = true
			settle("rejected", liveArgument(args, 0))
		}
		return LivePrimitive(Undefined()), nil
	})
	if err != nil {
		return LiveValue{}, LiveValue{}, err
	}
	return LiveValue{Object: resolve}, LiveValue{Object: reject}, nil
}

// LivePromiseReaction is a queued then/catch reaction (PerformPromiseThen).
type LivePromiseReaction struct {
	Capability *LivePromise // derived promise to settle
	Resolve    LiveValue    // its resolving function
	Reject     LiveValue    // its rejecting function
	Handler    LiveValue    // onFulfilled/onRejected, or undefined
	Type       string       // "fulfill" or "reject"
}

func (r *LiveCoreRealm) newPromiseCapability() (*LivePromise, LiveValue, LiveValue, error) {
	object, err := NewLiveOrdinaryObject(LiveValue{Object: r.PromisePrototype}, r.Coercion)
	if err != nil {
		return nil, LiveValue{}, LiveValue{}, err
	}
	p := newLivePromiseRecorded(object)
	r.notePromise(func() string { return "new:" + livePromiseID(p) })
	resolve, reject, err := r.promiseResolvingFunctions(p)
	return p, resolve, reject, err
}

// PerformPromiseThen: register reactions (queued if already settled), never run
// synchronously. Observed by the SDK bootstrap, which only registers.
func (r *LiveCoreRealm) promiseThen(this LiveValue, args []LiveValue) (LiveValue, error) {
	p, ok := this.Object.(*LivePromise)
	if !ok {
		return LiveValue{}, r.Coercion.typeError("Promise.prototype.then called on a non-Promise")
	}
	derived, resolve, reject, err := r.newPromiseCapability()
	if err != nil {
		return LiveValue{}, err
	}
	onF, onR := liveArgument(args, 0), liveArgument(args, 1)
	fulfill := LivePromiseReaction{Capability: derived, Resolve: resolve, Reject: reject, Handler: onF, Type: "fulfill"}
	rejectR := LivePromiseReaction{Capability: derived, Resolve: resolve, Reject: reject, Handler: onR, Type: "reject"}
	switch p.State {
	case "pending":
		r.notePromise(func() string { return "then:pending:" + livePromiseID(p) })
		p.FulfillReactions = append(p.FulfillReactions, fulfill)
		p.RejectReactions = append(p.RejectReactions, rejectR)
	case "fulfilled":
		r.notePromise(func() string { return "then:fulfilled:" + livePromiseID(p) })
		r.enqueuePromiseJob(LivePromiseJob{Kind: "reaction", Reaction: fulfill, Value: p.Result})
	case "rejected":
		r.notePromise(func() string { return "then:rejected:" + livePromiseID(p) })
		r.enqueuePromiseJob(LivePromiseJob{Kind: "reaction", Reaction: rejectR, Value: p.Result})
	}
	return LiveValue{Object: derived}, nil
}

// Promise.resolve(x): x unchanged if it is a promise with this constructor;
// otherwise a new promise resolved with x. The receiver must be an object.
func (r *LiveCoreRealm) promiseResolveStatic(this LiveValue, args []LiveValue) (LiveValue, error) {
	if this.Object == nil {
		return LiveValue{}, r.Coercion.typeError("Promise.resolve called on a non-object")
	}
	x := liveArgument(args, 0)
	if p, ok := x.Object.(*LivePromise); ok {
		ctor, err := p.Get(LivePrimitive(String("constructor")))
		if err != nil {
			return LiveValue{}, err
		}
		if ctor.Object == this.Object {
			return x, nil
		}
	}
	derived, resolve, _, err := r.newPromiseCapability()
	if err != nil {
		return LiveValue{}, err
	}
	if _, err = liveInvoke(resolve, LivePrimitive(Undefined()), []LiveValue{x}); err != nil {
		return LiveValue{}, err
	}
	return LiveValue{Object: derived}, nil
}

// NewPendingPromise returns a fresh pending promise with no resolving
// functions exposed. Used by declared async hosts whose jobs the caller does
// not run (e.g. the sync bootstrap stops before any microtask).
func (r *LiveCoreRealm) NewPendingPromise() (LiveValue, error) {
	object, err := NewLiveOrdinaryObject(LiveValue{Object: r.PromisePrototype}, r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	p := newLivePromiseRecorded(object)
	r.notePromise(func() string { return "new:" + livePromiseID(p) })
	return LiveValue{Object: p}, nil
}

// iterateForCombinator drives the iterator protocol and returns the values.
// Used by Promise.race/all; a non-iterable throws TypeError.
func (r *LiveCoreRealm) iterateForCombinator(source LiveValue) ([]LiveValue, error) {
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	method, err := r.GetProperty(source, LiveIteratorKey())
	if err != nil {
		return nil, err
	}
	if !liveIsCallable(method) {
		return nil, r.Coercion.typeError("is not iterable")
	}
	iterator, err := liveInvoke(method, source, nil)
	if err != nil {
		return nil, err
	}
	if iterator.Object == nil {
		return nil, r.Coercion.typeError("iterator is not an object")
	}
	next, err := iterator.Object.Get(str("next"))
	if err != nil {
		return nil, err
	}
	values := []LiveValue{}
	for {
		res, err := liveInvoke(next, iterator, nil)
		if err != nil {
			return nil, err
		}
		if res.Object == nil {
			return nil, r.Coercion.typeError("iterator result is not an object")
		}
		done, err := res.Object.Get(str("done"))
		if err != nil {
			return nil, err
		}
		if liveTruthy(done) {
			return values, nil
		}
		value, err := res.Object.Get(str("value"))
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
}

// combinator implements the common prologue of Promise.race/all/allSettled/any:
// NewPromiseCapability, then GetIterator; if that throws, reject the capability
// (so the result is a rejected promise, not a synchronous throw). The receiver
// must be an object. Each element is wrapped with this.resolve and a reaction
// is registered; the resolution jobs are queued, not run.
func (r *LiveCoreRealm) promiseCombinator(this LiveValue, args []LiveValue, register func(derived *LivePromise, resolve, reject LiveValue, values []LiveValue) error) (LiveValue, error) {
	if this.Object == nil {
		return LiveValue{}, r.Coercion.typeError("Promise combinator called on a non-object")
	}
	derived, resolve, reject, err := r.newPromiseCapability()
	if err != nil {
		return LiveValue{}, err
	}
	values, iterErr := r.iterateForCombinator(liveArgument(args, 0))
	if iterErr != nil {
		var thrown *LiveThrown
		if !asLiveThrown(iterErr, &thrown) {
			return LiveValue{}, iterErr
		}
		if _, err = liveInvoke(reject, LivePrimitive(Undefined()), []LiveValue{thrown.Value}); err != nil {
			return LiveValue{}, err
		}
		return LiveValue{Object: derived}, nil
	}
	if err = register(derived, resolve, reject, values); err != nil {
		return LiveValue{}, err
	}
	return LiveValue{Object: derived}, nil
}

func (r *LiveCoreRealm) installPromiseCombinators() error {
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	// Promise.race: resolve each element with this.resolve and register then
	// with the capability's resolve/reject; the queued jobs settle the result.
	race, err := r.NativeFunction("race", 1, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
		return r.promiseCombinator(this, args, func(derived *LivePromise, resolve, reject LiveValue, values []LiveValue) error {
			resolveStatic, err := this.Object.Get(str("resolve"))
			if err != nil {
				return err
			}
			// A race over ZERO members never settles, by spec, and a race over
			// members that are all pending never settles either. One of the
			// two is why the live program's root promise hangs
			// (remaining.md §2.30b), and the member list is the only thing that
			// tells them apart.
			r.notePromise(func() string {
				states := make([]string, 0, len(values))
				for _, v := range values {
					if p, ok := v.Object.(*LivePromise); ok {
						states = append(states, p.State)
						continue
					}
					states = append(states, "value")
				}
				return "race:" + livePromiseID(derived) + ":members=" +
					strconv.Itoa(len(values)) + ":" + strings.Join(states, ",")
			})
			for _, v := range values {
				next, err := liveInvoke(resolveStatic, this, []LiveValue{v})
				if err != nil {
					return err
				}
				then, err := r.GetProperty(next, str("then"))
				if err != nil {
					return err
				}
				if _, err = liveInvoke(then, next, []LiveValue{resolve, reject}); err != nil {
					return err
				}
			}
			return nil
		})
	})
	if err != nil {
		return err
	}
	// Promise.all: an empty iterable resolves to []. For non-empty inputs the
	// per-element fulfilment aggregation runs when the queued jobs settle; this
	// realm registers the reactions and leaves the result pending until then.
	all, err := r.NativeFunction("all", 1, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
		return r.promiseCombinator(this, args, func(derived *LivePromise, resolve, reject LiveValue, values []LiveValue) error {
			resolveStatic, err := this.Object.Get(str("resolve"))
			if err != nil {
				return err
			}
			if len(values) == 0 {
				empty, err := r.newArray(nil)
				if err != nil {
					return err
				}
				_, err = liveInvoke(resolve, LivePrimitive(Undefined()), []LiveValue{empty})
				return err
			}
			// The fulfilment aggregator, per ES2026 27.2.4.1 steps 8.h-8.l.
			//
			// This used to be a stub: `onFulfilled` returned undefined and
			// nothing counted, with a note saying the aggregator was "an
			// async-job boundary not exercised here". It WAS exercised, and it
			// was the whole barrier — the live 904 program aggregates its
			// fingerprint collectors with Promise.all, so the aggregate could
			// never fulfil, every race around it fell to its 800 ms timeout,
			// and the program's own 1,500 ms master timeout tore the run down
			// before a /tl body was ever assembled (remaining.md §2.10).
			//
			// remaining counts members not yet fulfilled and is shared by every
			// element handler; collected holds each value at its OWN index, so
			// the result is in index order rather than completion order. The
			// counter starts at one extra and is decremented once after the
			// loop, which is what stops a synchronously-fulfilling member from
			// resolving the aggregate before the remaining members are even
			// registered.
			remaining := 1
			collected := make([]LiveValue, len(values))
			settle := func() error {
				remaining--
				if remaining != 0 {
					return nil
				}
				array, err := r.newArray(collected)
				if err != nil {
					return err
				}
				_, err = liveInvoke(resolve, LivePrimitive(Undefined()), []LiveValue{array})
				return err
			}
			for index, v := range values {
				next, err := liveInvoke(resolveStatic, this, []LiveValue{v})
				if err != nil {
					return err
				}
				then, err := r.GetProperty(next, str("then"))
				if err != nil {
					return err
				}
				remaining++
				at := index
				onFulfilled, err := r.NativeFunction("", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
					value := LivePrimitive(Undefined())
					if len(args) > 0 {
						value = args[0]
					}
					collected[at] = value
					return LivePrimitive(Undefined()), settle()
				})
				if err != nil {
					return err
				}
				if _, err = liveInvoke(then, next, []LiveValue{{Object: onFulfilled}, reject}); err != nil {
					return err
				}
			}
			return settle()
		})
	})
	if err != nil {
		return err
	}
	// Promise.allSettled, ES2026 27.2.4.2. Never rejects: each member is
	// reported as {status:"fulfilled",value} or {status:"rejected",reason}, in
	// index order. Built on the same remaining/collected pair as all().
	allSettled, err := r.NativeFunction("allSettled", 1, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
		return r.promiseCombinator(this, args, func(_ *LivePromise, resolve, _ LiveValue, values []LiveValue) error {
			resolveStatic, err := this.Object.Get(str("resolve"))
			if err != nil {
				return err
			}
			remaining := 1
			collected := make([]LiveValue, len(values))
			settle := func() error {
				remaining--
				if remaining != 0 {
					return nil
				}
				array, err := r.newArray(collected)
				if err != nil {
					return err
				}
				_, err = liveInvoke(resolve, LivePrimitive(Undefined()), []LiveValue{array})
				return err
			}
			record := func(at int, status, field string) (LiveValue, error) {
				f, err := r.NativeFunction("", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
					value := LivePrimitive(Undefined())
					if len(args) > 0 {
						value = args[0]
					}
					entry, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
					if err != nil {
						return LiveValue{}, err
					}
					if err = r.define(entry, "status", LivePrimitive(String(status))); err != nil {
						return LiveValue{}, err
					}
					if err = r.define(entry, field, value); err != nil {
						return LiveValue{}, err
					}
					collected[at] = LiveValue{Object: entry}
					return LivePrimitive(Undefined()), settle()
				})
				return LiveValue{Object: f}, err
			}
			for index, v := range values {
				next, err := liveInvoke(resolveStatic, this, []LiveValue{v})
				if err != nil {
					return err
				}
				then, err := r.GetProperty(next, str("then"))
				if err != nil {
					return err
				}
				remaining++
				onFulfilled, err := record(index, "fulfilled", "value")
				if err != nil {
					return err
				}
				onRejected, err := record(index, "rejected", "reason")
				if err != nil {
					return err
				}
				if _, err = liveInvoke(then, next, []LiveValue{onFulfilled, onRejected}); err != nil {
					return err
				}
			}
			return settle()
		})
	})
	if err != nil {
		return err
	}
	// Promise.any, ES2026 27.2.4.3. The fulfilment path is implemented: the
	// first member to fulfil fulfils the result.
	//
	// The all-rejected path is an explicit unimplemented boundary, like
	// Promise.prototype.finally's callable thenable wrapping above: the spec
	// rejects with an AggregateError, and this realm has no AggregateError
	// constructor. Rejecting with some other error shape would be inventing a
	// value Chrome does not produce, so it errors instead of guessing.
	any, err := r.NativeFunction("any", 1, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
		return r.promiseCombinator(this, args, func(_ *LivePromise, resolve, _ LiveValue, values []LiveValue) error {
			resolveStatic, err := this.Object.Get(str("resolve"))
			if err != nil {
				return err
			}
			remaining := 1
			settle := func() error {
				remaining--
				if remaining != 0 {
					return nil
				}
				return fmt.Errorf("Promise.any rejection with AggregateError is not established in this realm")
			}
			for _, v := range values {
				next, err := liveInvoke(resolveStatic, this, []LiveValue{v})
				if err != nil {
					return err
				}
				then, err := r.GetProperty(next, str("then"))
				if err != nil {
					return err
				}
				remaining++
				onRejected, err := r.NativeFunction("", 1, false, func(_ LiveValue, _ []LiveValue) (LiveValue, error) {
					return LivePrimitive(Undefined()), settle()
				})
				if err != nil {
					return err
				}
				if _, err = liveInvoke(then, next, []LiveValue{resolve, LiveValue{Object: onRejected}}); err != nil {
					return err
				}
			}
			return settle()
		})
	})
	if err != nil {
		return err
	}
	resolve, err := r.NativeFunction("resolve", 1, false, r.promiseResolveStatic)
	if err != nil {
		return err
	}
	// Promise.reject, ES2026 27.2.4.6: a new capability rejected with the
	// argument, with no thenable unwrapping (unlike resolve).
	reject, err := r.NativeFunction("reject", 1, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
		if this.Object == nil {
			return LiveValue{}, r.Coercion.typeError("Promise.reject called on a non-object")
		}
		derived, _, rejectFn, err := r.newPromiseCapability()
		if err != nil {
			return LiveValue{}, err
		}
		if _, err = liveInvoke(rejectFn, LivePrimitive(Undefined()), []LiveValue{liveArgument(args, 0)}); err != nil {
			return LiveValue{}, err
		}
		return LiveValue{Object: derived}, nil
	})
	if err != nil {
		return err
	}
	// Promise.withResolvers, ES2026 27.2.4.8: {promise, resolve, reject}.
	withResolvers, err := r.NativeFunction("withResolvers", 0, false, func(this LiveValue, _ []LiveValue) (LiveValue, error) {
		if this.Object == nil {
			return LiveValue{}, r.Coercion.typeError("Promise.withResolvers called on a non-object")
		}
		derived, resolveFn, rejectFn, err := r.newPromiseCapability()
		if err != nil {
			return LiveValue{}, err
		}
		out, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return LiveValue{}, err
		}
		if err = r.define(out, "promise", LiveValue{Object: derived}); err != nil {
			return LiveValue{}, err
		}
		if err = r.define(out, "resolve", resolveFn); err != nil {
			return LiveValue{}, err
		}
		if err = r.define(out, "reject", rejectFn); err != nil {
			return LiveValue{}, err
		}
		return LiveValue{Object: out}, nil
	})
	if err != nil {
		return err
	}
	// Promise.try, ES2026 27.2.4.7: call the callback SYNCHRONOUSLY, resolve
	// the capability with its result, reject it with anything it throws.
	promiseTry, err := r.NativeFunction("try", 1, false, func(this LiveValue, args []LiveValue) (LiveValue, error) {
		if this.Object == nil {
			return LiveValue{}, r.Coercion.typeError("Promise.try called on a non-object")
		}
		derived, resolveFn, rejectFn, err := r.newPromiseCapability()
		if err != nil {
			return LiveValue{}, err
		}
		callback := liveArgument(args, 0)
		rest := []LiveValue{}
		if len(args) > 1 {
			rest = args[1:]
		}
		produced, callErr := liveInvoke(callback, LivePrimitive(Undefined()), rest)
		if callErr != nil {
			var thrown *LiveThrown
			if !errors.As(callErr, &thrown) {
				return LiveValue{}, callErr
			}
			if _, err = liveInvoke(rejectFn, LivePrimitive(Undefined()), []LiveValue{thrown.Value}); err != nil {
				return LiveValue{}, err
			}
			return LiveValue{Object: derived}, nil
		}
		if _, err = liveInvoke(resolveFn, LivePrimitive(Undefined()), []LiveValue{produced}); err != nil {
			return LiveValue{}, err
		}
		return LiveValue{Object: derived}, nil
	})
	if err != nil {
		return err
	}
	// Defined in real Chrome 155's own-name order, MEASURED on
	// https://www.twitch.tv/ 2026-10-20:
	// length,name,prototype,all,allSettled,any,race,resolve,reject,withResolvers,try
	statics := []struct {
		name  string
		value LiveObject
	}{
		{"all", all}, {"allSettled", allSettled}, {"any", any}, {"race", race},
		{"resolve", resolve}, {"reject", reject},
		{"withResolvers", withResolvers}, {"try", promiseTry},
	}
	for _, static := range statics {
		if err = r.define(r.Promise, static.name, LiveValue{Object: static.value}); err != nil {
			return err
		}
	}
	return nil
}

// DrainMicrotasks runs the promise job queue FIFO until empty (or the bound is
// hit), re-entering the VM for each VM-closure handler. This is the microtask
// checkpoint: reaction jobs (PerformPromiseThen) and thenable-resolution jobs.
// Order and values match Node and goja (evidence/2026-10-17/microtask/original/).
func (r *LiveCoreRealm) DrainMicrotasks(limit int) error {
	undefined := LivePrimitive(Undefined())
	for steps := 0; len(r.PromiseJobs) > 0; steps++ {
		if limit != 0 && steps >= limit {
			return fmt.Errorf("microtask drain limit exceeded")
		}
		job := r.PromiseJobs[0]
		r.PromiseJobs = r.PromiseJobs[1:]
		r.notePromise(func() string { return "run:" + job.Kind })
		switch job.Kind {
		case "reaction":
			reaction := job.Reaction
			if !liveIsCallable(reaction.Handler) {
				// No handler: pass the value straight to the capability.
				settle := reaction.Resolve
				if reaction.Type == "reject" {
					settle = reaction.Reject
				}
				if _, err := liveInvoke(settle, undefined, []LiveValue{job.Value}); err != nil {
					return err
				}
				continue
			}
			result, err := liveInvoke(reaction.Handler, undefined, []LiveValue{job.Value})
			if err != nil {
				var thrown *LiveThrown
				if !asLiveThrown(err, &thrown) {
					return err
				}
				if _, e := liveInvoke(reaction.Reject, undefined, []LiveValue{thrown.Value}); e != nil {
					return e
				}
				continue
			}
			if _, err = liveInvoke(reaction.Resolve, undefined, []LiveValue{result}); err != nil {
				return err
			}
		case "thenable":
			r.notePromise(func() string {
				return "run:thenable:" + livePromiseID(job.Promise) + ":" +
					liveDescribeThenable(job.Value, job.Then)
			})
			resolve, reject, err := r.promiseResolvingFunctions(job.Promise)
			if err != nil {
				return err
			}
			if _, err = liveInvoke(job.Then, job.Value, []LiveValue{resolve, reject}); err != nil {
				var thrown *LiveThrown
				if !asLiveThrown(err, &thrown) {
					return err
				}
				if _, e := liveInvoke(reject, undefined, []LiveValue{thrown.Value}); e != nil {
					return e
				}
			}
		default:
			return fmt.Errorf("unknown promise job kind %q", job.Kind)
		}
	}
	return nil
}

// FulfilledPromise returns a promise already fulfilled with value; its reactions
// are queued like any other. Used by declared async hosts that have the value
// ready (e.g. a digest computed in Go).
func (r *LiveCoreRealm) FulfilledPromise(value LiveValue) (LiveValue, error) {
	object, err := NewLiveOrdinaryObject(LiveValue{Object: r.PromisePrototype}, r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	p := newLivePromiseRecorded(object)
	r.notePromise(func() string { return "new:" + livePromiseID(p) })
	resolve, _, err := r.promiseResolvingFunctions(p)
	if err != nil {
		return LiveValue{}, err
	}
	if _, err = liveInvoke(resolve, LivePrimitive(Undefined()), []LiveValue{value}); err != nil {
		return LiveValue{}, err
	}
	return LiveValue{Object: p}, nil
}

// ArrayBufferView reads the bytes of a Uint8Array/ArrayBuffer argument, or nil.
func LiveReadBytes(v LiveValue) ([]byte, bool) {
	switch o := v.Object.(type) {
	case *LiveUint8Array:
		return append([]byte(nil), o.bytes()...), true
	case *LiveArrayBuffer:
		return append([]byte(nil), o.data...), true
	}
	return nil, false
}

// RejectedPromise returns a promise already rejected with reason; reactions
// are queued like any other. Used by declared async hosts.
func (r *LiveCoreRealm) RejectedPromise(reason LiveValue) (LiveValue, error) {
	object, err := NewLiveOrdinaryObject(LiveValue{Object: r.PromisePrototype}, r.Coercion)
	if err != nil {
		return LiveValue{}, err
	}
	p := newLivePromiseRecorded(object)
	r.notePromise(func() string { return "new:" + livePromiseID(p) })
	_, reject, err := r.promiseResolvingFunctions(p)
	if err != nil {
		return LiveValue{}, err
	}
	if _, err = liveInvoke(reject, LivePrimitive(Undefined()), []LiveValue{reason}); err != nil {
		return LiveValue{}, err
	}
	return LiveValue{Object: p}, nil
}

// SetJobHost routes this realm's promise jobs onto host's queue, modelling the
// single microtask queue a V8 isolate shares across its realms. The second
// (iframe) realm calls this with the page realm so draining the page realm's
// queue runs both realms' reactions in one checkpoint. Passing nil detaches.
func (r *LiveCoreRealm) SetJobHost(host *LiveCoreRealm) { r.jobHost = host }

// enqueuePromiseJob appends a job to the realm that owns the shared microtask
// queue: the job host if one is set, otherwise this realm. A job always runs on
// one queue, so a reaction cannot be enqueued twice.
func (r *LiveCoreRealm) enqueuePromiseJob(job LivePromiseJob) {
	if r.jobHost != nil {
		r.jobHost.PromiseJobs = append(r.jobHost.PromiseJobs, job)
		return
	}
	r.PromiseJobs = append(r.PromiseJobs, job)
}

// notePromise reports a promise-queue event to the research hook, if one is
// installed. The nil default is the production path and costs a branch.
func (r *LiveCoreRealm) notePromise(build func() string) {
	if r.ObservePromise != nil {
		r.ObservePromise(build())
	}
}

// livePromiseID is a stable per-promise handle for the research hook, derived
// from the object identity. It is only ever used in hook strings.
func livePromiseID(p *LivePromise) string { return fmt.Sprintf("%p", p) }

// liveDescribeThenable renders a thenable's shape for the promise log: its own
// string keys and whether its `then` is a Go host function or a VM closure.
// Diagnostic only; it runs under notePromise, which is off unless a run asked
// for the log.
func liveDescribeThenable(v, then LiveValue) string {
	kind := "then=?"
	if fn, ok := then.Object.(*LiveFunction); ok {
		if fn.options.Native {
			kind = "then=host:" + fn.options.Name
		} else {
			kind = "then=vm:" + fn.options.Name
		}
	} else if then.Object != nil {
		kind = fmt.Sprintf("then=%T", then.Object)
	}
	// If the thenable IS one of our promises, its id and state are the whole
	// answer: a pending inner promise means the outer one can never settle,
	// and the id says whether the promise log ever saw it created.
	inner := ""
	if p, ok := v.Object.(*LivePromise); ok {
		inner = ":inner=" + livePromiseID(p) + ":state=" + p.State
	} else if v.Object != nil {
		inner = fmt.Sprintf(":inner=%T", v.Object)
	}
	names := []string{}
	if owner, ok := v.Object.(LiveOrdinaryEnumerable); ok {
		keys, err := owner.OrdinaryOwnKeys()
		if err == nil {
			for _, key := range keys {
				if key.Symbol != nil || key.Object != nil {
					continue
				}
				names = append(names, key.Primitive.Str)
				if len(names) == 12 {
					names = append(names, "…")
					break
				}
			}
		}
	}
	return kind + inner + ":keys=" + strings.Join(names, ",")
}

// liveDescribeSettled names a settled value's shape for the promise log.
func liveDescribeSettled(v LiveValue) string {
	switch {
	case v.Symbol != nil:
		return "symbol"
	case v.Object != nil:
		if _, ok := v.Object.(LiveCallable); ok {
			return "function"
		}
		return "object"
	}
	switch v.Primitive.Kind {
	case KindNull:
		return "NULL"
	case KindUndefined:
		return "undefined"
	case KindString:
		if len(v.Primitive.Str) > 24 {
			return "string:" + strconv.Itoa(len(v.Primitive.Str))
		}
		return "string:" + v.Primitive.Str
	case KindNumber:
		return "number"
	case KindBoolean:
		return "boolean"
	}
	return "?"
}

// LiveForceFulfil fulfils a pending promise from OUTSIDE the program, enqueuing
// its reactions exactly as the internal settle path does.
//
// This is a DIAGNOSTIC, not a semantic feature, and it is never on the
// header-emission path. Its single purpose is to answer a question that no
// amount of reading can: when the live program's collector finishes and parks
// on one promise nothing ever resolves, is that promise the ONLY thing between
// the collector and the /tl send, or is there further missing work behind it?
// Forcing it and watching what the program then does answers that in one run.
//
// It deliberately does not run jobs itself: the caller drains the queue, so the
// forced settlement is observed through the program's own job loop.
func (r *LiveCoreRealm) LiveForceFulfil(p *LivePromise, v LiveValue) bool {
	if p == nil || p.State != "pending" {
		return false
	}
	p.State, p.Result = "fulfilled", v
	reactions := p.FulfillReactions
	r.notePromise(func() string {
		return "forced:fulfilled:reactions=" + strconv.Itoa(len(reactions)) +
			":value=" + liveDescribeSettled(v) + ":" + livePromiseID(p)
	})
	for _, reaction := range reactions {
		r.enqueuePromiseJob(LivePromiseJob{Kind: "reaction", Reaction: reaction, Value: v})
	}
	p.FulfillReactions, p.RejectReactions = nil, nil
	return true
}

// LivePromisePending reports whether this promise is still pending, and how
// many fulfil reactions are waiting on it. A pending promise with reactions is
// one the program is actually blocked on; a pending promise with none is just
// an unused capability.
func (p *LivePromise) LivePromisePending() (bool, int) {
	if p == nil {
		return false, 0
	}
	return p.State == "pending", len(p.FulfillReactions)
}
