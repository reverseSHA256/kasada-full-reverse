package vm

import (
	"encoding/json"
	"os"
	"testing"
)

// Reconstructs evidence/2026-10-17/microtask/original/drain-probes.js and checks
// the microtask drain order/values against Node (goja identical).
func TestLiveDrainMicrotasksMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livemicrotask-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Order []string
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	r, err := NewLiveCoreRealm()
	if err != nil {
		t.Fatal(err)
	}
	key := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	undefined := LivePrimitive(Undefined())
	log := []string{}
	rec := func(s string) { log = append(log, s) }
	fn := func(body func(a []LiveValue) (LiveValue, error)) LiveValue {
		f, _ := r.NativeFunction("", 1, false, func(_ LiveValue, a []LiveValue) (LiveValue, error) { return body(a) })
		return LiveValue{Object: f}
	}
	invoke := func(recv LiveValue, name string, args ...LiveValue) LiveValue {
		m, err := r.GetProperty(recv, key(name))
		if err != nil {
			t.Fatal(err)
		}
		v, err := liveInvoke(m, recv, args)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	resolveStatic := func(v LiveValue) LiveValue {
		m, _ := r.Promise.Get(key("resolve"))
		out, err := liveInvoke(m, LiveValue{Object: r.Promise}, []LiveValue{v})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	rejectStatic := func(v LiveValue) LiveValue {
		// Promise.reject is not installed; build a rejected promise directly.
		object, _ := NewLiveOrdinaryObject(LiveValue{Object: r.PromisePrototype}, r.Coercion)
		p := &LivePromise{LiveOrdinaryObject: object, State: "pending"}
		_, reject, _ := r.promiseResolvingFunctions(p)
		_, _ = liveInvoke(reject, undefined, []LiveValue{v})
		return LiveValue{Object: p}
	}
	toStr := func(v LiveValue) string {
		s, _ := r.Coercion.ToString(v)
		return s
	}
	// then-chain
	p := resolveStatic(num(1))
	q := invoke(p, "then", fn(func(a []LiveValue) (LiveValue, error) {
		rec("a" + toStr(a[0]))
		return num(a[0].Primitive.Num + 1), nil
	}))
	invoke(q, "then", fn(func(a []LiveValue) (LiveValue, error) { rec("b" + toStr(a[0])); return undefined, nil }))
	// reject-catch
	rc := invoke(rejectStatic(str("E")), "then", fn(func(a []LiveValue) (LiveValue, error) { rec("f"); return undefined, nil }))
	invoke(rc, "catch", fn(func(a []LiveValue) (LiveValue, error) { rec("c" + toStr(a[0])); return undefined, nil }))
	// fifo
	x := invoke(resolveStatic(undefined), "then", fn(func(a []LiveValue) (LiveValue, error) { rec("x1"); return undefined, nil }))
	invoke(x, "then", fn(func(a []LiveValue) (LiveValue, error) { rec("x2"); return undefined, nil }))
	y := invoke(resolveStatic(undefined), "then", fn(func(a []LiveValue) (LiveValue, error) { rec("y1"); return undefined, nil }))
	invoke(y, "then", fn(func(a []LiveValue) (LiveValue, error) { rec("y2"); return undefined, nil }))
	// throw-rejects
	tr := invoke(resolveStatic(num(0)), "then", fn(func(a []LiveValue) (LiveValue, error) { return LiveValue{}, &LiveThrown{Value: str("T")} }))
	invoke(tr, "catch", fn(func(a []LiveValue) (LiveValue, error) { rec("caught" + toStr(a[0])); return undefined, nil }))
	// adopt-thenable
	thenable, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
	_ = thenable.Set(key("then"), fn(func(a []LiveValue) (LiveValue, error) {
		rec("thenable")
		_, _ = liveInvoke(a[0], undefined, []LiveValue{num(7)})
		return undefined, nil
	}))
	at := resolveStatic(LiveValue{Object: thenable})
	invoke(at, "then", fn(func(a []LiveValue) (LiveValue, error) { rec("got" + toStr(a[0])); return undefined, nil }))
	// passthrough
	pt := invoke(resolveStatic(num(5)), "then", LivePrimitive(Null()))
	invoke(pt, "then", fn(func(a []LiveValue) (LiveValue, error) { rec("p" + toStr(a[0])); return undefined, nil }))

	if err = r.DrainMicrotasks(10000); err != nil {
		t.Fatal(err)
	}
	gb, _ := json.Marshal(log)
	wb, _ := json.Marshal(fixture.Order)
	if string(gb) != string(wb) {
		t.Fatalf("drain order\n got %s\nwant %s", gb, wb)
	}
}
