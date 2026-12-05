package vm

import "testing"

// Promise.all must FULFIL with the member values, in index order, once every
// member has fulfilled.
//
// This test exists because it did not, and the consequence was the whole
// barrier. The implementation registered an `onFulfilled` that returned
// undefined and counted nothing, with a comment conceding "the fulfilment
// aggregator is an async-job boundary not exercised here" — so
// `Promise.all([...])` on a non-empty iterable could only ever REJECT. The
// live 904 program aggregates its fingerprint collectors with exactly that
// call, so the aggregate never settled, every race around it fell to its
// timeout, and the program's own 1,500 ms master timeout tore the run down
// before it could assemble a /tl body (remaining.md §2.1, §2.6, §2.10).
//
// Spec reference is ES2026 27.2.4.1; Node/V8 is the baseline engine.
func TestPromiseAllFulfilsWithMemberValuesInOrder(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	undefined := LivePrimitive(Undefined())

	resolveStatic, err := r.Promise.Get(str("resolve"))
	if err != nil {
		t.Fatal(err)
	}
	// Deliberately NOT in ascending order of settling: all() must preserve
	// INDEX order in its result, not completion order.
	members := []LiveValue{}
	for _, n := range []float64{10, 20, 30} {
		member, err := liveInvoke(resolveStatic, LiveValue{Object: r.Promise}, []LiveValue{num(n)})
		if err != nil {
			t.Fatal(err)
		}
		members = append(members, member)
	}
	list, err := r.newArray(members)
	if err != nil {
		t.Fatal(err)
	}
	allStatic, err := r.Promise.Get(str("all"))
	if err != nil {
		t.Fatal(err)
	}
	aggregate, err := liveInvoke(allStatic, LiveValue{Object: r.Promise}, []LiveValue{list})
	if err != nil {
		t.Fatal(err)
	}
	var settled string
	var got []LiveValue
	record := func(kind string) LiveValue {
		f, err := r.NativeFunction("", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			settled = kind
			got = args
			return undefined, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: f}
	}
	then, err := r.GetProperty(aggregate, str("then"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = liveInvoke(then, aggregate, []LiveValue{record("fulfilled"), record("rejected")}); err != nil {
		t.Fatal(err)
	}
	if err = r.DrainMicrotasks(10000); err != nil {
		t.Fatal(err)
	}
	if settled != "fulfilled" {
		t.Fatalf("Promise.all over three fulfilled members settled %q, want \"fulfilled\"; "+
			"an all() that never fulfils makes every aggregate in the program hang", settled)
	}
	if len(got) != 1 || got[0].Object == nil {
		t.Fatalf("fulfilment value is not an object: %#v", got)
	}
	length, err := got[0].Object.Get(str("length"))
	if err != nil {
		t.Fatal(err)
	}
	if length.Primitive.Num != 3 {
		t.Fatalf("fulfilment array length %v, want 3", length.Primitive.Num)
	}
	for i, want := range []float64{10, 20, 30} {
		element, err := got[0].Object.Get(num(float64(i)))
		if err != nil {
			t.Fatal(err)
		}
		if element.Primitive.Num != want {
			t.Errorf("value[%d] = %v, want %v (index order, not completion order)",
				i, element.Primitive.Num, want)
		}
	}
}

// An empty iterable fulfils with an empty array, which the implementation
// already handled; kept so the fix cannot regress that path.
func TestPromiseAllFulfilsImmediatelyForAnEmptyIterable(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	undefined := LivePrimitive(Undefined())
	empty, err := r.newArray(nil)
	if err != nil {
		t.Fatal(err)
	}
	allStatic, err := r.Promise.Get(str("all"))
	if err != nil {
		t.Fatal(err)
	}
	aggregate, err := liveInvoke(allStatic, LiveValue{Object: r.Promise}, []LiveValue{empty})
	if err != nil {
		t.Fatal(err)
	}
	settled := ""
	f, err := r.NativeFunction("", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		settled = "fulfilled"
		return undefined, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	then, err := r.GetProperty(aggregate, str("then"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = liveInvoke(then, aggregate, []LiveValue{{Object: f}, undefined}); err != nil {
		t.Fatal(err)
	}
	if err = r.DrainMicrotasks(10000); err != nil {
		t.Fatal(err)
	}
	if settled != "fulfilled" {
		t.Fatalf("Promise.all([]) settled %q, want \"fulfilled\"", settled)
	}
}

// A rejecting member must still reject the aggregate; the fix must not trade
// one direction for the other.
func TestPromiseAllRejectsWhenAMemberRejects(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	undefined := LivePrimitive(Undefined())
	resolveStatic, err := r.Promise.Get(str("resolve"))
	if err != nil {
		t.Fatal(err)
	}
	good, err := liveInvoke(resolveStatic, LiveValue{Object: r.Promise}, []LiveValue{num(1)})
	if err != nil {
		t.Fatal(err)
	}
	// Built with the constructor, not Promise.reject: this realm implements
	// the constructor, then/catch/finally, resolve, race and all, but NOT
	// Promise.reject (CLAUDE.md §6.3). Noted here because a test reaching for
	// it fails with "call target requires a callable Go host object", which
	// reads like a harness fault rather than a missing intrinsic.
	executor, err := r.NativeFunction("", 2, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
		if len(args) < 2 {
			return LivePrimitive(Undefined()), nil
		}
		return liveInvoke(args[1], LivePrimitive(Undefined()), []LiveValue{str("boom")})
	})
	if err != nil {
		t.Fatal(err)
	}
	bad, err := r.Promise.Construct([]LiveValue{{Object: executor}})
	if err != nil {
		t.Fatal(err)
	}
	list, err := r.newArray([]LiveValue{good, bad})
	if err != nil {
		t.Fatal(err)
	}
	allStatic, err := r.Promise.Get(str("all"))
	if err != nil {
		t.Fatal(err)
	}
	aggregate, err := liveInvoke(allStatic, LiveValue{Object: r.Promise}, []LiveValue{list})
	if err != nil {
		t.Fatal(err)
	}
	settled, reason := "", ""
	make1 := func(kind string) LiveValue {
		f, err := r.NativeFunction("", 1, false, func(_ LiveValue, args []LiveValue) (LiveValue, error) {
			settled = kind
			if len(args) > 0 {
				reason = args[0].Primitive.Str
			}
			return undefined, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: f}
	}
	then, err := r.GetProperty(aggregate, str("then"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = liveInvoke(then, aggregate, []LiveValue{make1("fulfilled"), make1("rejected")}); err != nil {
		t.Fatal(err)
	}
	if err = r.DrainMicrotasks(10000); err != nil {
		t.Fatal(err)
	}
	if settled != "rejected" {
		t.Fatalf("Promise.all with a rejecting member settled %q, want \"rejected\"", settled)
	}
	if reason != "boom" {
		t.Errorf("rejection reason %q, want \"boom\"", reason)
	}
}
