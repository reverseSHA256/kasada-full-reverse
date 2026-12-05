package vm

import (
	"strings"
	"testing"
)

// The 904 program fills a 19-key envelope and the step log cannot show what
// lands in it: every non-primitive operand is recorded as the literal string
// "object", so writes to the envelope keys all read back as "object" and say
// nothing about their contents. Three rounds of reasoning about which promises
// never settle failed to identify which fields are degraded.
//
// ObserveWrite is a nil-default research hook, in the same shape as
// LiveNullishMetadataSites: it costs nothing when unset, records only, and
// changes no value the program can see.

func TestObserveWriteIsSilentWhenUnset(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	r.ObserveWrite = nil
	SetObserveWrite(nil)
	o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		t.Fatal(err)
	}
	// With no hook installed a write must still just work.
	if err = o.Set(LivePrimitive(String("an")), LivePrimitive(Number(7))); err != nil {
		t.Fatal(err)
	}
	got, err := o.Get(LivePrimitive(String("an")))
	if err != nil {
		t.Fatal(err)
	}
	if got.Primitive.Num != 7 {
		t.Fatalf("value not stored, got %v", got.Primitive.Num)
	}
}

func TestObserveWriteReportsKeyAndValueAndDoesNotAlterIt(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	seen := []string{}
	r.ObserveWrite = func(target LiveObject, key string, value LiveValue) {
		seen = append(seen, key+"="+LiveDescribeValue(value, 2))
	}
	SetObserveWrite(r.ObserveWrite)
	defer SetObserveWrite(nil)
	o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		t.Fatal(err)
	}
	if err = inner.Set(LivePrimitive(String("w")), LivePrimitive(Number(1920))); err != nil {
		t.Fatal(err)
	}
	if err = o.Set(LivePrimitive(String("fs")), LivePrimitive(String("timeout"))); err != nil {
		t.Fatal(err)
	}
	if err = o.Set(LivePrimitive(String("cd")), LiveValue{Object: inner}); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(seen, " | ")
	// A degraded field and a populated one must be distinguishable, which is
	// the whole point of the hook.
	if !strings.Contains(joined, `fs="timeout"`) {
		t.Errorf("a string field must be reported with its value, got %q", joined)
	}
	if !strings.Contains(joined, "cd={") || !strings.Contains(joined, "w:1920") {
		t.Errorf("an object field must be reported with its own properties, got %q", joined)
	}
	// Observation must not disturb the stored values.
	back, err := o.Get(LivePrimitive(String("cd")))
	if err != nil {
		t.Fatal(err)
	}
	if back.Object != inner.identity && back.Object != LiveObject(inner) {
		t.Error("the stored object was replaced by observation")
	}
}

func TestLiveDescribeValueIsBoundedAndHandlesCycles(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	o, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		t.Fatal(err)
	}
	// A self-reference must not recurse forever.
	if err = o.Set(LivePrimitive(String("self")), LiveValue{Object: o}); err != nil {
		t.Fatal(err)
	}
	described := LiveDescribeValue(LiveValue{Object: o}, 3)
	if described == "" {
		t.Fatal("a cyclic object must still describe")
	}
	if len(described) > 4096 {
		t.Fatalf("description is %d chars; it must stay bounded", len(described))
	}
	// Primitives describe plainly.
	for _, c := range []struct {
		in   LiveValue
		want string
	}{
		{LivePrimitive(Undefined()), "undefined"},
		{LivePrimitive(Null()), "null"},
		{LivePrimitive(Bool(true)), "true"},
		{LivePrimitive(Number(0.216)), "0.216"},
	} {
		if got := LiveDescribeValue(c.in, 2); got != c.want {
			t.Errorf("LiveDescribeValue(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

// Single-letter keys like "a", "b" and "e" are ordinary property names that any
// object may carry, so observing a write by KEY ALONE cannot tell an envelope
// field from an unrelated object's property. An audit built on key alone
// reported several fields as degraded that may simply have been other objects'
// properties. The observer therefore reports the receiver, so writes can be
// grouped by the object that actually accumulates the envelope's keys.

func TestObserveWriteReportsTheReceivingObject(t *testing.T) {
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	type write struct {
		target LiveObject
		key    string
	}
	seen := []write{}
	r.ObserveWrite = func(target LiveObject, key string, value LiveValue) {
		seen = append(seen, write{target: target, key: key})
	}
	SetObserveWrite(r.ObserveWrite)
	defer SetObserveWrite(nil)

	envelope, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		t.Fatal(err)
	}
	unrelated, err := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	if err != nil {
		t.Fatal(err)
	}
	// Both objects take a property called "a".
	if err = envelope.Set(LivePrimitive(String("a")), LivePrimitive(Number(1))); err != nil {
		t.Fatal(err)
	}
	if err = unrelated.Set(LivePrimitive(String("a")), LivePrimitive(Number(2))); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 {
		t.Fatalf("expected 2 writes, got %d", len(seen))
	}
	if seen[0].target == seen[1].target {
		t.Fatal("the two writes must be attributable to different receivers")
	}
	// And the receiver must be the object actually written to.
	if seen[0].target != LiveObject(envelope) && seen[0].target != envelope.identity {
		t.Error("first write was not attributed to the envelope object")
	}
}
