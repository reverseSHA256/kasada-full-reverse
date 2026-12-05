package vm

import "testing"

// regenerator's `values(iterable)`, ES-independent but exactly the bundled
// implementation's behaviour: an iterable answers through its
// Symbol.iterator, an object that already has next() is returned as-is, an
// array-like is walked by index, and anything else yields a done-only
// iterator rather than throwing.
//
// This was an explicit boundary ("regenerator delegate iteration semantics are
// not established"), and it stopped the live 904 run at 47,087 steps the moment
// the program stopped throwing earlier and reached its first `yield*`
// (remaining.md §2.31e).
func TestRegeneratorValuesWalksAnArray(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	rg, err := InstallLiveRegenerator(r)
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	valuesFn, err := rg.Exports.Get(str("values"))
	if err != nil {
		t.Fatal(err)
	}
	list, err := r.newArray([]LiveValue{num(10), num(20)})
	if err != nil {
		t.Fatal(err)
	}
	iterator, err := liveInvoke(valuesFn, LivePrimitive(Undefined()), []LiveValue{list})
	if err != nil {
		t.Fatalf("values([10,20]) failed: %v", err)
	}
	next, err := r.GetProperty(iterator, str("next"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		value float64
		done  bool
	}{{10, false}, {20, false}, {0, true}} {
		step, err := liveInvoke(next, iterator, nil)
		if err != nil {
			t.Fatal(err)
		}
		done, err := r.GetProperty(step, str("done"))
		if err != nil {
			t.Fatal(err)
		}
		if liveTruthy(done) != want.done {
			t.Fatalf("done = %v, want %v", liveTruthy(done), want.done)
		}
		if want.done {
			break
		}
		value, err := r.GetProperty(step, str("value"))
		if err != nil {
			t.Fatal(err)
		}
		if value.Primitive.Num != want.value {
			t.Fatalf("value = %v, want %v", value.Primitive.Num, want.value)
		}
	}
}

// A generator that delegates with `yield*` must surrender its own next() to the
// inner iterator until that iterator is done, then resume at the recorded
// nextLoc with the inner return value bound to resultName.
//
// The generator is built the way the live program builds its own: through the
// exported `wrap`, with an inner function that reads and writes the context.
func TestRegeneratorDelegateYieldDrivesTheInnerIterator(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	rg, err := InstallLiveRegenerator(r)
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	undefined := LivePrimitive(Undefined())

	inner, err := r.NativeFunction("", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		context := liveArgument(args, 0)
		at, err := r.GetProperty(context, str("next"))
		if err != nil {
			return LiveValue{}, err
		}
		// "end" is a STRING, and a string LiveValue carries Num 0, so the
		// numeric switch must not see it or the generator restarts its
		// delegation forever.
		if at.Primitive.Kind == KindString {
			stop, err := r.GetProperty(context, str("stop"))
			if err != nil {
				return LiveValue{}, err
			}
			return liveInvoke(stop, context, nil)
		}
		switch at.Primitive.Num {
		case 0:
			// yield* [10,20], landing at 2 with the result in t0.
			list, err := r.newArray([]LiveValue{num(10), num(20)})
			if err != nil {
				return LiveValue{}, err
			}
			delegate, err := r.GetProperty(context, str("delegateYield"))
			if err != nil {
				return LiveValue{}, err
			}
			return liveInvoke(delegate, context, []LiveValue{list, str("t0"), num(2)})
		case 2:
			// Yields 99 and parks at "end", exactly as compiled output does.
			if err = r.SetProperty(context, str("next"), str("end")); err != nil {
				return LiveValue{}, err
			}
			return num(99), nil
		}
		// `case "end": return context.stop()` — stop() is what sets
		// context.done, so a generator that merely parks at "end" is still not
		// done. That distinction is why this test first expected the wrong
		// thing.
		stop, err := r.GetProperty(context, str("stop"))
		if err != nil {
			return LiveValue{}, err
		}
		return liveInvoke(stop, context, nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	wrapFn, err := rg.Exports.Get(str("wrap"))
	if err != nil {
		t.Fatal(err)
	}
	locs, err := r.newArray(nil)
	if err != nil {
		t.Fatal(err)
	}
	generator, err := liveInvoke(wrapFn, undefined,
		[]LiveValue{{Object: inner}, undefined, undefined, locs})
	if err != nil {
		t.Fatal(err)
	}
	next, err := r.GetProperty(generator, str("next"))
	if err != nil {
		t.Fatal(err)
	}
	// The delegated values come out of the OUTER generator, in order, then the
	// outer generator's own value, then done.
	for _, want := range []struct {
		value float64
		done  bool
	}{{10, false}, {20, false}, {99, false}, {0, true}} {
		step, err := liveInvoke(next, generator, nil)
		if err != nil {
			t.Fatalf("next() failed: %v", err)
		}
		value, err := r.GetProperty(step, str("value"))
		if err != nil {
			t.Fatal(err)
		}
		done, err := r.GetProperty(step, str("done"))
		if err != nil {
			t.Fatal(err)
		}
		if liveTruthy(done) != want.done {
			t.Fatalf("done = %v, want %v (value %v)",
				liveTruthy(done), want.done, value.Primitive.Num)
		}
		if !want.done && value.Primitive.Num != want.value {
			t.Fatalf("value = %v, want %v", value.Primitive.Num, want.value)
		}
	}
}
