package vm

import (
	"encoding/json"
	"os"
	"testing"
)

// Fixture: Node report; goja and Frida QJS identical
// (evidence/2026-10-17/promise/then/). Only synchronously observable behavior
// is checked; reaction jobs are queued, never run.
func TestLivePromiseThenMatchesOriginal(t *testing.T) {
	b, err := os.ReadFile("testdata/livepromisethen-original.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name   string
			Result json.RawMessage
			Error  string
			Log    []string
		}
	}
	if err = json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	str := func(s string) LiveValue { return LivePrimitive(String(s)) }
	num := func(n float64) LiveValue { return LivePrimitive(Number(n)) }
	und := LivePrimitive(Undefined())
	for _, c := range fixture.Cases {
		r, err := NewLiveCoreRealm()
		if err != nil {
			t.Fatal(err)
		}
		proto := r.PromisePrototype
		method := func(o LiveObject, name string) *LiveFunction {
			v, _ := o.Get(str(name))
			f, ok := v.Object.(*LiveFunction)
			if !ok {
				t.Fatalf("%s missing", name)
			}
			return f
		}
		newP := func() (LiveValue, LiveValue) {
			var resolve LiveValue
			exec, _ := r.NativeFunction("", 2, false, func(_ LiveValue, a []LiveValue) (LiveValue, error) { resolve = liveArgument(a, 0); return und, nil })
			p, err := r.Promise.Construct([]LiveValue{{Object: exec}})
			if err != nil {
				t.Fatal(err)
			}
			return p, resolve
		}
		log := []string{}
		var got any
		gotErr := ""
		metaOf := func(host LiveObject, name string) []any {
			f := method(host, name)
			n, _ := f.Get(str("name"))
			l, _ := f.Get(str("length"))
			d, _, _ := host.(interface {
				OwnProperty(LiveValue) (LiveProperty, bool, error)
			}).OwnProperty(str(name))
			return []any{n.Primitive.Str, l.Primitive.Num, d.Writable, d.Enumerable, d.Configurable}
		}
		invoke := func(this LiveValue, name string, args ...LiveValue) (LiveValue, error) {
			f, err := r.GetProperty(this, str(name))
			if err != nil {
				return LiveValue{}, err
			}
			return liveInvoke(f, this, args)
		}
		catchErr := func(err error) string {
			var th *LiveThrown
			if !asLiveThrown(err, &th) {
				t.Fatalf("%s: %v", c.Name, err)
			}
			n, _ := th.Value.Object.Get(str("name"))
			return n.Primitive.Str
		}
		switch c.Name {
		case "then:meta", "catch:meta", "finally:meta":
			got = metaOf(proto, c.Name[:len(c.Name)-5])
		case "resolve:meta":
			got = metaOf(r.Promise, "resolve")
		case "then-returns-promise":
			p, _ := newP()
			q, err := invoke(p, "then", und)
			if err != nil {
				t.Fatal(err)
			}
			_, isPromise := q.Object.(*LivePromise)
			pr, _ := q.Object.(*LivePromise).GetPrototypeOf()
			got = []any{isPromise, q.Object == p.Object, pr.Object == LiveObject(proto)}
		case "then-noncallable-ignored":
			p, _ := newP()
			if _, err = invoke(p, "then", num(5), str("x")); err != nil {
				t.Fatal(err)
			}
			got = "ok"
		case "then-no-sync-call":
			p, resolve := newP()
			if _, err = liveInvoke(resolve, und, []LiveValue{num(1)}); err != nil {
				t.Fatal(err)
			}
			cb, _ := r.NativeFunction("", 1, false, func(LiveValue, []LiveValue) (LiveValue, error) { log = append(log, "cb"); return und, nil })
			if _, err = invoke(p, "then", LiveValue{Object: cb}); err != nil {
				t.Fatal(err)
			}
			log = append(log, "after")
			got = "ok"
		case "catch-delegates-then":
			p, _ := newP()
			q, err := invoke(p, "catch", und)
			if err != nil {
				t.Fatal(err)
			}
			_, got = q.Object.(*LivePromise)
		case "finally-returns-promise":
			p, _ := newP()
			q, err := invoke(p, "finally", und)
			if err != nil {
				t.Fatal(err)
			}
			_, got = q.Object.(*LivePromise)
		case "resolve-wraps":
			q, err := invoke(LiveValue{Object: r.Promise}, "resolve", num(5))
			if err != nil {
				t.Fatal(err)
			}
			_, isPromise := q.Object.(*LivePromise)
			pr, _ := q.Object.(*LivePromise).GetPrototypeOf()
			got = []any{isPromise, pr.Object == LiveObject(proto)}
		case "resolve-idempotent":
			p, _ := newP()
			q, err := invoke(LiveValue{Object: r.Promise}, "resolve", p)
			if err != nil {
				t.Fatal(err)
			}
			got = q.Object == p.Object
		case "resolve-receiver":
			// The probe catches the throw and returns the error name as a value.
			resolve := method(r.Promise, "resolve")
			if _, err = resolve.Call(LivePrimitive(Null()), []LiveValue{num(1)}); err != nil {
				got = catchErr(err)
			} else {
				got = "no-throw"
			}
		case "then-receiver-nonpromise":
			then := method(proto, "then")
			o, _ := NewLiveOrdinaryObject(LiveValue{Object: r.ObjectPrototype}, r.Coercion)
			cb, _ := r.NativeFunction("", 1, false, func(LiveValue, []LiveValue) (LiveValue, error) { return und, nil })
			if _, err = then.Call(LiveValue{Object: o}, []LiveValue{{Object: cb}}); err != nil {
				got = catchErr(err)
			} else {
				got = "no-throw"
			}
		default:
			t.Fatalf("unreconstructed %s", c.Name)
		}
		if gotErr != c.Error {
			t.Errorf("%s: error %q want %q", c.Name, gotErr, c.Error)
		}
		if c.Error == "" {
			gb, _ := json.Marshal(got)
			var w, g any
			_ = json.Unmarshal(c.Result, &w)
			_ = json.Unmarshal(gb, &g)
			wb, _ := json.Marshal(w)
			gb, _ = json.Marshal(g)
			if string(gb) != string(wb) {
				t.Errorf("%s: got %s want %s", c.Name, gb, wb)
			}
		}
		lb, _ := json.Marshal(log)
		wl, _ := json.Marshal(c.Log)
		if string(lb) != string(wl) {
			t.Errorf("%s: log %s want %s", c.Name, lb, wl)
		}
	}
}
