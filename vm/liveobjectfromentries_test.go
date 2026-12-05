package vm

import "testing"

// Object.fromEntries must build an object from [key, value] pairs.
//
// It was MISSING. The realm installs 19 Object statics (create,
// defineProperties, getOwnPropertyDescriptor(s), getOwnPropertyNames,
// getOwnPropertySymbols, keys, values, entries, getPrototypeOf,
// setPrototypeOf, isExtensible, preventExtensions, freeze, seal, isFrozen,
// isSealed, hasOwn, is, assign) and `fromEntries` is not one of them, although
// it has been a standard intrinsic since ES2019.
//
// Found by attributing the VM's calls-on-an-undefined-target to the member
// chain the program walked: at step 358,310 the chain ends
// `… sent abrupt return Object fromEntries`, so the live 904 program calls it,
// the call threw, and the generator took an abrupt return
// (remaining.md §2.14).
//
// Spec: ES2026 20.1.2.7.
func TestObjectFromEntriesBuildsAnObjectFromPairs(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }

	fromEntries, err := r.Object.Get(str("fromEntries"))
	if err != nil {
		t.Fatal(err)
	}
	if fromEntries.Object == nil {
		t.Fatal("Object.fromEntries is absent; the live program calls it")
	}
	pair := func(key string, value LiveValue) LiveValue {
		a, err := NewLiveArray(LiveValue{Object: r.ArrayPrototype}, r.Coercion, 2)
		if err != nil {
			t.Fatal(err)
		}
		if err = a.Set(str("0"), str(key)); err != nil {
			t.Fatal(err)
		}
		if err = a.Set(str("1"), value); err != nil {
			t.Fatal(err)
		}
		return LiveValue{Object: a}
	}
	list, err := NewLiveArray(LiveValue{Object: r.ArrayPrototype}, r.Coercion, 3)
	if err != nil {
		t.Fatal(err)
	}
	for i, entry := range []LiveValue{
		pair("a", num(1)), pair("b", str("two")), pair("a", num(3)),
	} {
		if err = list.Set(str(string(rune('0'+i))), entry); err != nil {
			t.Fatal(err)
		}
	}
	got, err := liveInvoke(fromEntries, LiveValue{Object: r.Object}, []LiveValue{{Object: list}})
	if err != nil {
		t.Fatalf("Object.fromEntries threw: %v", err)
	}
	if got.Object == nil {
		t.Fatalf("Object.fromEntries returned a non-object: %#v", got)
	}
	b, err := got.Object.Get(str("b"))
	if err != nil {
		t.Fatal(err)
	}
	if b.Primitive.Str != "two" {
		t.Errorf(`result.b = %#v, want "two"`, b)
	}
	// A repeated key takes the LAST value, because each entry is an ordinary
	// property set.
	a, err := got.Object.Get(str("a"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Primitive.Num != 3 {
		t.Errorf("result.a = %v, want 3 (a later entry overwrites an earlier one)", a.Primitive.Num)
	}
	// The result is an ordinary object: it reads Object.prototype members.
	if _, err = got.Object.Get(str("hasOwnProperty")); err != nil {
		t.Errorf("the result does not inherit from Object.prototype: %v", err)
	}
}

// An empty iterable gives an empty object, not undefined.
func TestObjectFromEntriesOnAnEmptyListGivesAnEmptyObject(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	fromEntries, err := r.Object.Get(str("fromEntries"))
	if err != nil {
		t.Fatal(err)
	}
	if fromEntries.Object == nil {
		t.Fatal("Object.fromEntries is absent")
	}
	empty, err := NewLiveArray(LiveValue{Object: r.ArrayPrototype}, r.Coercion, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := liveInvoke(fromEntries, LiveValue{Object: r.Object}, []LiveValue{{Object: empty}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Object == nil {
		t.Fatalf("got %#v, want an empty object", got)
	}
	enumerable, ok := got.Object.(LiveOrdinaryEnumerable)
	if !ok {
		t.Fatal("the result is not an ordinary enumerable object")
	}
	keys, err := enumerable.OrdinaryOwnKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 0 {
		t.Errorf("result has %d own keys, want 0", len(keys))
	}
}
